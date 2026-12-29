//! Handler regressions for numbered IDENTITY classes, including outstanding receipts.
//! The same vectors also run against both release-enabled definitions in isolation.

use super::*;
use crate::{handlers::nft_rights as rights, meter::Meter};
use chain_tx::{
    nft_ops::binding,
    nft_rights::{display_replacement_work, END, GRANT, LOCK, UNLOCK},
    nft_works::RECEIPT_REFUSE,
    schema::Value::{self, List, Struct, Uint},
};

const EXPECT_RELEASE: bool = true;
const DUE: u64 = BLOCK.time_ms + DAY;
const END_AT: u64 = DUE + 10_000;
const ORIGINAL: u16 = Unit::PRIMARY_PENDING | Unit::UNPLACED;
type ResultRu = (Result<(), Fail>, u64);

fn definition(version: u32) -> Params {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(e) = chain_tx::versions::entry_params(v) {
            r.apply_params(&e).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.issuance_start_day = 20_810;
    }
    assert!(r.joint_19() && r.private_identity_class() && r.nft_held() && r.private_book());
    assert_eq!(release_enabled(&r), EXPECT_RELEASE);
    assert_eq!(r.accepts_op(0x1415, 2), EXPECT_RELEASE);
    assert_eq!(r.accepts_op(0x1446, 1), EXPECT_RELEASE);
    Params::new(r)
}

fn pending(mask: u8) -> Vec<u8> {
    let mut b = vec![0; 196];
    b[..4].copy_from_slice(&[0x17, 0x41, 0, 2]);
    b[6] = mask;
    b[54] = 1;
    b[71..79].copy_from_slice(&DUE.to_be_bytes());
    b[79..111].copy_from_slice(&P);
    b[111..143].copy_from_slice(&w(&ADDR));
    b[164..].fill(0xaa);
    b
}

// Seed the record in the same state as the existing class. No mutation
// of the stored class or of the pending terms is expected at the deadline.
fn start(p: &Params, raw: u8, row: Option<Vec<u8>>) -> (State, B32) {
    let (mut s, id) = with_open_work(&world(), work_body());
    let mut work = work_of(&s, &id);
    work.birth_currency = p.currency_asset;
    typed::put(&mut s, &keys::work(&id), &work).unwrap();
    let mut c = class_of(&s, &id, 2);
    c.binding = raw;
    assert_eq!(rights::identity::numbered(&c), raw == binding::IDENTITY);
    typed::put(&mut s, &keys::nft_class(&id, 2), &c).unwrap();
    if let Some(b) = row {
        s.set(&keys::class_terms(&id, 2), b).unwrap();
    }
    (s, id)
}

fn call(
    s: &mut State,
    p: &Params,
    who: (TxHeader, Signer),
    now: u64,
    tag: u8,
    op: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
) -> ResultRu {
    let (mut h, sg) = who;
    h.rule_version = p.version;
    h.fee_mode = 3;
    let block = Block { time_ms: now, ..BLOCK };
    let meter = Meter::unlimited();
    let tx = [tag; 32];
    let ctx = Cx { block: &block, tx_id: &tx, meter: &meter, ..cx(&h, &sg, p) };
    let mut o = Overlay::new(&*s);
    let result = op(&mut o, &ctx);
    if result.is_ok() {
        let diff = o.into_diff();
        s.apply(&diff).unwrap();
    } else {
        assert!(o.diff().is_empty(), "a rejection or bad record must precede the first write");
    }
    (result, meter.op_work())
}

fn issue(s: &mut State, p: &Params, id: B32, now: u64, to: [u8; 20]) -> ResultRu {
    call(s, p, by(P, ADDR), now, 1, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(to, 1)])))
}

fn accept(s: &mut State, p: &Params, rid: B32, now: u64, who: [u8; 20]) -> ResultRu {
    call(s, p, zero(who), now, 4, |s, c| receipt_accept(s, c, &no::ReceiptAccept { receipt_id: rid, fee: 0 }))
}

fn refuse(s: &mut State, p: &Params, rid: B32, now: u64, who: [u8; 20]) {
    let list = Struct(vec![List(vec![Value::b32(&rid)])]);
    let got = call(s, p, zero(who), now, 5, |s, c| works::run(s, c, RECEIPT_REFUSE, &list));
    assert_eq!(got, (Ok(()), price::receipt_end(p.prices())));
}

fn expire(s: &mut State, p: &Params, id: B32) {
    let t = receipt_of(s, &id).expires_ms;
    receipt_end_in(s, &id, t - 1, Some(&p.rules)).unwrap();
    assert!(records::exists(s, &keys::receipt(&id)).unwrap());
    receipt_end_in(s, &id, t, Some(&p.rules)).unwrap();
    assert!(!records::exists(s, &keys::receipt(&id)).unwrap());
    receipt_end_in(s, &id, t + 1, Some(&p.rules)).unwrap();
}

fn read_cost(p: &Params) -> u64 {
    p.prices().read() * u64::from(EXPECT_RELEASE)
}

#[test]
fn issue_and_move_use_block_time_without_rewriting_the_class_or_terms() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let read = p.prices().read();
        let delta = read_cost(&p);
        for step in [0, 255] {
            for now in [DUE - 1, DUE, DUE + 1] {
                let released = EXPECT_RELEASE && now >= DUE;
                let mut row = pending(0);
                row[53] = step;
                let (mut s, id) = start(&p, binding::IDENTITY, Some(row.clone()));
                let (mut control, _) = start(&p, if released { binding::FREE } else { binding::IDENTITY }, None);
                let batch = mint_body(id, 2, vec![entry(ADDR, 1), entry(QW, 2)]);
                let many = |s: &mut State| call(s, &p, by(P, ADDR), now, 1, |s, c| mint(s, c, &batch));
                let (result, ru) = many(&mut control);
                result.unwrap();
                assert_eq!(many(&mut s), (Ok(()), ru + if released { delta } else { 0 }));
                assert_eq!(unit(&s, &id, 2, 1).holder, w(&ADDR));
                for serial in [2, 3] {
                    let u = unit(&s, &id, 2, serial);
                    if released {
                        assert_eq!((u.status, u.holder, u.flags), (Unit::HELD, w(&QW), 0));
                    } else {
                        assert_eq!((u.status, u.holder), (Unit::PENDING, ZERO32));
                        assert_eq!(receipt_of(&s, &u.lock_ref).origin, Receipt::MINT);
                    }
                }
                let move_one =
                    |s: &mut State| call(s, &p, zero(ADDR), now, 2, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW)));
                if released {
                    let (result, ru) = move_one(&mut control);
                    result.unwrap();
                    assert_eq!(move_one(&mut s), (Ok(()), ru + read));
                    let u = unit(&s, &id, 2, 1);
                    assert_eq!((u.holder, u.transfer_count, u.flags), (w(&QW), 1, 0));
                } else {
                    assert_eq!(move_one(&mut s), (Err(Fail::field(0x3418, 2)), read + delta));
                }
                assert_eq!(class_of(&s, &id, 2).binding, binding::IDENTITY);
                assert_eq!(s.get(&keys::class_terms(&id, 2)).unwrap(), Some(row));
                conserved(&s, &id);
            }
        }
    }
}

#[test]
fn a_returned_mint_still_needs_consent_and_legacy_placements_still_settle() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let read = p.prices().read();
        let (mut s, id) = start(&p, binding::IDENTITY, Some(pending(0)));
        let first = ids::receipt_id(&[1; 32], 1);
        issue(&mut s, &p, id, DUE - 10, QW).0.unwrap();
        let mut timed = s.copy_full();
        expire(&mut timed, &p, first);
        assert_eq!(unit(&timed, &id, 2, 1).flags, ORIGINAL);
        conserved(&timed, &id);
        refuse(&mut s, &p, first, DUE - 9, QW);
        assert_eq!(unit(&s, &id, 2, 1).flags, ORIGINAL);
        for now in [DUE - 2, DUE, DUE + 1] {
            let mut offered = s.copy_full();
            let got = call(&mut offered, &p, zero(ADDR), now, 2, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW)));
            assert_eq!(got, (Ok(()), 2 * read + price::receipt(p.prices())));
            let rid = ids::receipt_id(&[2; 32], 1);
            let u = unit(&offered, &id, 2, 1);
            assert_eq!((u.status, u.lock_ref, u.flags), (Unit::PENDING, rid, ORIGINAL));
            let r = receipt_of(&offered, &rid);
            assert_eq!(r.origin, if EXPECT_RELEASE { Receipt::MINT } else { Receipt::TRANSFER });
            for origin in [r.origin, Receipt::TRANSFER] {
                let mut branch = offered.copy_full();
                typed::put(&mut branch, &keys::receipt(&rid), &Receipt { origin, ..r.clone() }).unwrap();
                let mut returned = branch.copy_full();
                refuse(&mut returned, &p, rid, now + 1, QW);
                let back = unit(&returned, &id, 2, 1);
                assert_eq!((back.holder, back.flags, back.transfer_count), (w(&ADDR), ORIGINAL, 0));
                conserved(&returned, &id);
                let taken = accept(&mut branch, &p, rid, now + 1, QW);
                assert_eq!(taken, (Ok(()), read_cost(&p) + read * u64::from(p.heirs)));
                let u = unit(&branch, &id, 2, 1);
                assert_eq!((u.holder, u.flags, u.lock_ref), (w(&QW), 0, ZERO32));
                assert_eq!(u.transfer_count, u32::from(origin == Receipt::TRANSFER));
                conserved(&branch, &id);
            }
        }
    }
}

#[test]
fn ordinary_gifts_do_not_turn_into_new_mints_on_refusal_or_expiry() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let raw = if EXPECT_RELEASE { binding::IDENTITY } else { binding::FREE };
        let (mut s, id) = start(&p, raw, Some(pending(0)));
        issue(&mut s, &p, id, DUE - 1, ADDR).0.unwrap();
        let got = call(&mut s, &p, zero(ADDR), DUE, 2, |s, c| transfer(s, c, &send(id, 2, 1, 1, BOB)));
        assert_eq!(got, (Ok(()), 2 * p.prices().read() + read_cost(&p) + price::receipt(p.prices())));
        let rid = ids::receipt_id(&[2; 32], 1);
        let r = receipt_of(&s, &rid);
        assert_eq!(r.origin, Receipt::TRANSFER);
        assert_eq!(unit(&s, &id, 2, 1).flags, Unit::PRIMARY_PENDING);

        let mut take = s.copy_full();
        assert_eq!(accept(&mut take, &p, rid, DUE + 1, BOB), (Ok(()), read_cost(&p)));
        let u = unit(&take, &id, 2, 1);
        assert_eq!((u.holder, u.flags, u.transfer_count), (w(&BOB), 0, 1));
        conserved(&take, &id);

        // An outstanding unmarked transfer does not authorize a bound placement.
        let mut bound = s.copy_full();
        let mut class = class_of(&bound, &id, 2);
        class.binding = binding::IDENTITY;
        typed::put(&mut bound, &keys::nft_class(&id, 2), &class).unwrap();
        bound.delete(&keys::class_terms(&id, 2)).unwrap();
        let expected = if EXPECT_RELEASE { Err(Fail::field(0x3418, 1)) } else { Ok(()) };
        assert_eq!(accept(&mut bound, &p, rid, DUE + 1, BOB), (expected, read_cost(&p)));
        conserved(&bound, &id);

        // The prepaid return never needs a terms lookup, even for bad bytes.
        s.set(&keys::class_terms(&id, 2), vec![0x17, 0x41, 0, 2]).unwrap();
        for expired in [false, true] {
            let mut back = s.copy_full();
            if expired {
                expire(&mut back, &p, rid);
            } else {
                refuse(&mut back, &p, rid, DUE + 1, BOB);
            }
            let u = unit(&back, &id, 2, 1);
            assert_eq!((u.holder, u.flags, u.transfer_count), (w(&ADDR), Unit::PRIMARY_PENDING, 0));
            conserved(&back, &id);
        }
    }
}

#[test]
fn invalid_pending_rows_stop_before_delivery_and_terms_read_is_metered_before_decode() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let read = p.prices().read();
        let mut legacy = pending(0);
        legacy.truncate(164);
        legacy[3] = 1;
        let mut no_origin = pending(0);
        no_origin[164..].fill(0);
        for row in [legacy, no_origin] {
            let (mut s, id) = start(&p, binding::IDENTITY, None);
            let paid = price::MINT_ENTRY + p.prices().absent() + read;
            assert_eq!(issue(&mut s, &p, id, DUE - 1, ADDR), (Ok(()), paid + read_cost(&p)));
            s.set(&keys::class_terms(&id, 2), row).unwrap();
            let (result, used) = call(&mut s, &p, zero(ADDR), DUE, 2, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW)));
            assert_eq!(used, read + read_cost(&p));
            if EXPECT_RELEASE {
                assert!(matches!(result, Err(Fail::Stop(_))));
            } else {
                assert_eq!(result, Err(Fail::field(0x3418, 2)));
            }
            let meter = Meter::new(2 * read - 1, 0, 0);
            let got = call(&mut s, &p, zero(ADDR), DUE, 3, |s, c| {
                transfer(s, &Cx { meter: &meter, ..*c }, &send(id, 2, 1, 1, QW))
            });
            let expected =
                if EXPECT_RELEASE { Fail::Rule(Reject::new(codes::WORK_EXHAUSTED)) } else { Fail::field(0x3418, 2) };
            assert_eq!(got.0, Err(expected));
            assert_eq!(meter.out_of_work(), EXPECT_RELEASE);
            assert_eq!(unit(&s, &id, 2, 1).holder, w(&ADDR));
            conserved(&s, &id);
        }
    }
}

#[test]
fn an_unsigned_recipient_still_gets_a_receipt_and_acceptance_proves_its_unit() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let (mut s, id) = start(&p, binding::IDENTITY, Some(pending(0)));
        issue(&mut s, &p, id, DUE, BOB).0.unwrap();
        let rid = ids::receipt_id(&[1; 32], 1);
        let r = receipt_of(&s, &rid);
        assert_eq!((r.origin, r.recipient), (Receipt::MINT, w(&BOB)));
        let u = unit(&s, &id, 2, 1);
        assert_eq!((u.status, u.holder, u.lock_ref), (Unit::PENDING, ZERO32, rid));
        let denied = accept(&mut s, &p, rid, DUE + 1, CAROL);
        assert_eq!(denied, (Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)), 0));
        let mut bad = s.copy_full();
        bad.set(&keys::class_terms(&id, 2), vec![0x17, 0x41, 0, 2]).unwrap();
        let (result, ru) = accept(&mut bad, &p, rid, DUE + 1, BOB);
        assert_eq!(ru, read_cost(&p));
        if EXPECT_RELEASE {
            assert!(matches!(result, Err(Fail::Stop(_))));
            for invalid in [
                Unit { lock_ref: [9; 32], ..u.clone() },
                Unit { holder: w(&ADDR), ..u.clone() },
                Unit { status: Unit::HELD, ..u.clone() },
                Unit { flags: 1 << 9, ..u.clone() },
            ] {
                let mut invalid_state = s.copy_full();
                typed::put(&mut invalid_state, &keys::unit(&id, 2, 1), &invalid).unwrap();
                let (result, ru) = accept(&mut invalid_state, &p, rid, DUE + 1, BOB);
                assert!(matches!(result, Err(Fail::Stop(_))));
                assert_eq!(ru, read_cost(&p));
            }
        } else {
            result.unwrap();
        }
        assert_eq!(accept(&mut s, &p, rid, DUE + 1, BOB), (Ok(()), read_cost(&p)));
        assert_eq!(unit(&s, &id, 2, 1).flags, 0);
        assert_eq!(accept(&mut s, &p, rid, DUE + 2, BOB), (Err(Fail::field(codes::NOT_FOUND, 1)), 0));
        conserved(&s, &id);
    }
}

fn grant(id: &B32, right: u128, mode: u128) -> Value {
    Struct(vec![
        Value::b32(id),
        Uint(2),
        Uint(1),
        Uint(1),
        Uint(right),
        Uint(0),
        Uint(1),
        Value::b32(&Q),
        Uint(END_AT.into()),
        Uint(mode),
        Uint(u128::from(mode == 1)),
    ])
}

fn lock(id: &B32, votes: u128) -> Value {
    Struct(vec![
        Value::b32(id),
        Uint(2),
        Uint(1),
        Uint(1),
        Uint(1),
        Value::b32(&Q),
        Uint(END_AT.into()),
        Uint(votes),
        Value::b32(&ZERO32),
    ])
}

fn right(s: &mut State, p: &Params, now: u64, code: u16, body: Value) -> ResultRu {
    call(s, p, by(P, ADDR), now, 6, |s, c| rights::run(s, c, code, &body))
}

fn minted(p: &Params) -> (State, B32) {
    let (mut s, id) = start(p, binding::IDENTITY, EXPECT_RELEASE.then(|| pending(0)));
    issue(&mut s, p, id, DUE - 5, ADDR).0.unwrap();
    (s, id)
}

#[test]
fn only_new_voting_holds_follow_release_and_the_original_mask_survives() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let (s, id) = minted(&p);
        for now in [DUE - 1, DUE, DUE + 1] {
            let released = EXPECT_RELEASE && now >= DUE;
            let mut ordinary = s.copy_full();
            assert_eq!(right(&mut ordinary, &p, now, GRANT, grant(&id, 4, 1)), (Ok(()), 0));
            let mut vote = s.copy_full();
            let got = right(&mut vote, &p, now, GRANT, grant(&id, 4, 3));
            let expected = if released { Ok(()) } else { Err(Fail::field(0x348d, 10)) };
            assert_eq!(got, (expected, 0));
            let mut escrow = s.copy_full();
            let got = right(&mut escrow, &p, now, LOCK, lock(&id, 1));
            let expected = if released { Ok(()) } else { Err(Fail::field(0x348d, 2)) };
            assert_eq!(got, (expected, read_cost(&p)));
            if released {
                assert_eq!(
                    right(&mut escrow, &p, now + 1, GRANT, grant(&id, 4, 1)),
                    (Err(Fail::field(0x3476, 5)), p.prices().read())
                );
                assert_eq!(
                    right(&mut ordinary, &p, now + 1, LOCK, lock(&id, 1)),
                    (Err(Fail::field(0x3476, 8)), read_cost(&p))
                );
            }
            let mut masked = s.copy_full();
            let mut row = pending(1 << 4);
            if !EXPECT_RELEASE {
                row.truncate(164);
                row[3] = 1;
                row[53..].fill(0);
            }
            masked.set(&keys::class_terms(&id, 2), row).unwrap();
            assert_eq!(right(&mut masked, &p, now, GRANT, grant(&id, 4, 3)), (Err(Fail::field(0x3470, 5)), 0));
            assert_eq!(right(&mut masked, &p, now, GRANT, grant(&id, 1, 3)), (Ok(()), 0));
        }
    }
}

fn grant_end(id: &B32, from: u64) -> Value {
    let row = Struct(vec![
        Uint(1),
        Uint(0),
        Uint(3),
        Uint(0),
        Value::b32(&Q),
        Uint(from.into()),
        Uint(END_AT.into()),
        Uint(1),
        Uint(1),
    ]);
    Struct(vec![Value::b32(id), Uint(2), Uint(1), Value::b32(&ZERO32), row])
}

#[test]
fn only_a_returned_and_released_item_can_carry_a_hold_while_marked() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let (mut s, id) = start(&p, binding::IDENTITY, EXPECT_RELEASE.then(|| pending(0)));
        issue(&mut s, &p, id, DUE - 4, QW).0.unwrap();
        for returned in [false, true] {
            let mut branch = s.copy_full();
            if returned {
                refuse(&mut branch, &p, ids::receipt_id(&[1; 32], 1), DUE - 3, QW);
            }
            for now in [DUE - 1, DUE] {
                let allowed = EXPECT_RELEASE && returned && now == DUE;
                let expected = if allowed { Ok(()) } else { Err(Fail::field(0x341a, 3)) };
                let mut locked = branch.copy_full();
                let mut granted = branch.copy_full();
                assert_eq!(right(&mut locked, &p, now, LOCK, lock(&id, 0)), (expected.clone(), read_cost(&p)));
                assert_eq!(right(&mut granted, &p, now, GRANT, grant(&id, 1, 3)), (expected, 0));
                if allowed {
                    let hold_id = unit(&locked, &id, 2, 1).lock_ref;
                    let unlock = Struct(vec![Value::b32(&hold_id)]);
                    assert_eq!(right(&mut locked, &p, END_AT, UNLOCK, unlock), (Ok(()), 0));
                    assert_eq!(right(&mut granted, &p, END_AT, END, grant_end(&id, now)), (Ok(()), 0));
                    for back in [&mut granted, &mut locked] {
                        assert_eq!(unit(back, &id, 2, 1).flags, ORIGINAL);
                        call(back, &p, zero(ADDR), END_AT + 1, 8, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW)))
                            .0
                            .unwrap();
                        assert_eq!(unit(back, &id, 2, 1).status, Unit::PENDING);
                        assert_eq!(receipt_of(back, &ids::receipt_id(&[8; 32], 1)).origin, Receipt::MINT);
                        conserved(back, &id);
                    }
                }
            }
            if returned {
                // Even a synthetic mark on a plain FREE class confers no additional rights.
                let mut class = class_of(&branch, &id, 2);
                class.binding = binding::FREE;
                typed::put(&mut branch, &keys::nft_class(&id, 2), &class).unwrap();
                if EXPECT_RELEASE {
                    branch.delete(&keys::class_terms(&id, 2)).unwrap();
                }
                let denied = (Err(Fail::field(0x341a, 3)), 0);
                assert_eq!(right(&mut branch, &p, DUE, LOCK, lock(&id, 0)), denied);
                assert_eq!(right(&mut branch, &p, DUE, GRANT, grant(&id, 1, 3)), denied);
            }
        }
    }
}

#[test]
fn an_existing_lock_or_held_grant_survives_release_until_its_own_end() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = definition(v);
        let read = p.prices().read();
        for code in [LOCK, GRANT] {
            let (mut s, id) = minted(&p);
            let body = if code == LOCK { lock(&id, 0) } else { grant(&id, 1, 3) };
            let charge = if code == LOCK { read_cost(&p) } else { 0 };
            assert_eq!(right(&mut s, &p, DUE - 3, code, body), (Ok(()), charge));
            let destroy = |s: &mut State, t| call(s, &p, zero(ADDR), t, 7, |s, c| burn(s, c, &burn_body(id, 2, 1, 1)));
            let cleanup_ru = 2 * read + read_cost(&p) + display_replacement_work();
            let mut prior = s.copy_full();
            assert_eq!(destroy(&mut prior, DUE - 2), (Ok(()), cleanup_ru));
            assert_eq!(unit(&prior, &id, 2, 1).status, Unit::BURNED);
            conserved(&prior, &id);
            let mut at = s.copy_full();
            let expected = if EXPECT_RELEASE { (Err(Fail::field(0x341a, 3)), 2 * read) } else { (Ok(()), cleanup_ru) };
            assert_eq!(destroy(&mut at, DUE), expected);
            let deny = if EXPECT_RELEASE { Fail::field(0x341a, 3) } else { Fail::field(0x3418, 2) };
            let moved = call(&mut s, &p, zero(ADDR), DUE, 8, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW)));
            assert_eq!(moved, (Err(deny), read + read_cost(&p)));

            // The original owner's normal end remains independent of class terms.
            let (op, body, err) = if code == LOCK {
                let hold = unit(&s, &id, 2, 1).lock_ref;
                (UNLOCK, Struct(vec![Value::b32(&hold)]), 0x3475)
            } else {
                (END, grant_end(&id, DUE - 3), 0x3473)
            };
            let field = if code == LOCK { 1 } else { 5 };
            s.set(&keys::class_terms(&id, 2), vec![0x17, 0x41, 0, 2]).unwrap();
            assert_eq!(right(&mut s, &p, END_AT - 1, op, body.clone()), (Err(Fail::field(err, field)), 0));
            assert_eq!(right(&mut s, &p, END_AT, op, body), (Ok(()), 0));
            assert_eq!(unit(&s, &id, 2, 1).flags, Unit::PRIMARY_PENDING);
            assert_eq!(destroy(&mut s, END_AT + 1), (Ok(()), read));
            conserved(&s, &id);
        }
    }
}
