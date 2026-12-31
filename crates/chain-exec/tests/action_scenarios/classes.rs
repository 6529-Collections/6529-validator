use super::*;
use chain_tx::beyond::authority as auth;

#[path = "classes/gated.rs"]
pub(super) mod gated;
#[path = "classes/pooled_identity.rs"]
mod pooled_identity;

/// Keep the signed 41 fields untouched. A missing term starts at issue.
pub(super) fn extended(base: Value) -> Vec<Value> {
    let S(mut f) = base else { panic!("expected a class declaration") };
    assert_eq!(f.len(), 41);
    f.resize(75, N(0));
    f[49] = N(255);
    f[54] = S(vec![N(0), z(), N(0), N(0), N(0), N(0)]);
    f[58] = auth::empty();
    f[68] = L(vec![]);
    f[70] = z();
    f[74] = L(vec![]);
    f
}

use chain_exec::handlers::{
    beyond::{classes, roles::records as life},
    market::class_id,
    nft_rights::identity,
};
use chain_tx::{
    beyond::classes::{Declaration, EARNED, SEATS, SERIAL},
    codes::{self, Reject},
    ops::Op,
};

use super::nft_builders as builders;
const ADD: (u16, u16) = (0x1411, 3);

fn create(x: &mut Run, options: Option<(u128, Vec<Value>)>) -> B32 {
    let mut op = builders::work(addr(1));
    let Op::WorkCreate(a) = &mut op else { unreachable!() };
    a.no_export = 1;
    a.mutability = no::mutability::FROZEN;
    let (version, body) = if let Some((mask, parties)) = options {
        let mut f = a.to_fields();
        f[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
        f.extend([N(8), N(mask), L(parties)]);
        (2, S(f))
    } else {
        (1, op.to_value())
    };
    let start = x.request(1, person(1), (0x1407, version), body, 0);
    ids::object_id(&start, 0, ids::kind::WORK)
}
fn row(x: &Run, id: &B32, ci: u8) -> NftClass {
    typed::get(&x.s, &keys::nft_class(id, ci)).unwrap()
}
fn work(x: &Run, id: &B32) -> Work {
    typed::get(&x.s, &keys::work(id)).unwrap()
}
fn life(x: &Run, id: &B32, ci: u8) -> life::ClassLife {
    life::load(&x.s, &life::class_life(id, ci)).unwrap().unwrap()
}
fn decide(x: &mut Run, id: B32, count: u8, accept: u8) {
    let digest = chain_exec::handlers::beyond::draft_commitment(&x.s, &id).unwrap();
    let op = Op::CreatorAccept(no::CreatorAccept {
        work_id: id,
        manifest_hash: builders::MANIFEST,
        class_count: count,
        floor: no::floor::ALWAYS_RECORDED,
        accept,
    });
    let S(mut fields) = op.to_value() else { unreachable!() };
    if accept == no::accept::ACCEPT {
        x.request(1, person(1), (op.code(), 1), S(fields.clone()), codes::STALE_VERSION);
        let mut stale = fields.clone();
        stale.push(b([0x77; 32]));
        x.request(1, person(1), (op.code(), 2), S(stale), codes::STALE_VERSION);
    }
    fields.push(b(digest));
    x.request(1, person(1), (op.code(), 2), S(fields), 0);
}
fn serial(id: B32) -> Vec<Value> {
    let mut f = extended(builders::terms(id, false, false));
    f[1] = N(16);
    f[3] = N(SERIAL.into());
    f[4] = N(0);
    f[17] = N(2);
    f[52] = N(DAY.into());
    f[53] = N(2);
    f
}

pub(super) fn fixed_cap(w: B32, cap: u128, allowed: Option<u128>) -> Vec<Value> {
    let mut f = extended(builders::terms(w, false, false));
    let mut reference = ZERO32;
    reference[16..].copy_from_slice(&cap.to_be_bytes());
    f[10] = N(chain_tx::beyond::classes::CAPPED.into());
    f[13] = N(no::gift::NONE.into());
    f[21] = b(reference);
    if let Some(fee) = allowed {
        f[39] = N(1);
        f[40] = N(fee);
    }
    f
}

fn face_cap(w: B32, price: u128, k: u64) -> Vec<Value> {
    let mut f = fixed_cap(w, 0, Some(3));
    f[3] = N(no::supply::WINDOW.into());
    f[5] = N((T - DAY).into());
    f[6] = N((T + DAY).into());
    f[11] = N(no::sale::FIXED_PRICE.into());
    f[12] = N(price);
    f[17] = N(2);
    f[20] = N(k.into());
    f
}

#[test]
fn signed_static_caps_bind_birth_terms_and_keep_optional_fee_limits() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    let mut fixed = fixed_cap(w, 100, Some(0));
    fixed[52] = N(DAY.into());
    fixed[53] = N(1);
    x.request(1, person(1), ADD, S(fixed), 0);
    let c = row(&x, &w, 1);
    assert_eq!((c.binding, c.binding_arg, c.price, c.gift_rule), (6, 0, 0, 3));
    assert_eq!(&c.binding_ref[16..], &100u128.to_be_bytes());
    assert_eq!(identity::fee_cap(&x.s, &w, 1).unwrap(), Some(0));
    let t = x.s.get(&keys::class_terms(&w, 1)).unwrap().unwrap();
    assert_eq!(&t[..7], &[0x17, 0x41, 0, 1, 0, 2, 0]);
    assert_eq!(t[147], 1);
    x.request(1, person(1), ADD, S(face_cap(w, 10_001, 7_500)), 0);
    let c = row(&x, &w, 2);
    assert_eq!((c.binding, c.binding_arg, c.binding_ref, c.price, c.pay_asset), (6, 7_500, ZERO32, 10_001, ZERO32));
    assert_eq!(identity::fee_cap(&x.s, &w, 2).unwrap(), Some(3));
    x.request(1, person(1), ADD, S(fixed_cap(w, 5, None)), 0);
    assert_eq!(identity::fee_cap(&x.s, &w, 3).unwrap(), None);
    assert!(!records::exists(&x.s, &keys::class_terms(&w, 3)).unwrap());
    decide(&mut x, w, 3, no::accept::ACCEPT);
    assert_eq!(work(&x, &w).status, Work::OPEN);
}

#[test]
fn static_caps_check_the_payment_asset_and_every_limit_before_fees() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    let base = fixed_cap(w, 100, None);
    let mut priced = face_cap(w, 10_000, 1);
    for (field, value, bad, code) in [
        (14, N(1), 14, codes::FIELD_RULE),
        (19, b(x.cur()), 21, codes::FIELD_RULE),
        (21, N(1), 21, codes::FIELD_RULE),
        (22, z(), 22, codes::FIELD_RULE),
        (22, b([1; 32]), 22, codes::FIELD_RULE),
        (40, N(2), 40, codes::BAD_ENUM),
        (41, N(1), 41, codes::FIELD_RULE),
        (41, N(x.p.rules.max_amount + 1), 41, codes::FIELD_BOUND),
    ] {
        let mut f = base.clone();
        f[field - 1] = value;
        x.uncharged(1, person(1), ADD, S(f), Reject::field(code, bad, 0));
    }
    priced[12] = N(9_999);
    x.uncharged(1, person(1), ADD, S(priced), Reject::field(codes::FIELD_RULE, 21, 0));
    let mut ordinary = extended(builders::terms(w, false, false));
    ordinary[39] = N(1);
    x.uncharged(1, person(1), ADD, S(ordinary), Reject::field(codes::FIELD_RULE, 40, 0));
    for (floor, min, field) in [(101, 0, 16), (0, 101, 17)] {
        let mut f = base.clone();
        f[15] = N(floor);
        f[16] = S(vec![N(1), N(1), N(0), N(min), N(0), N(0)]);
        x.uncharged(1, person(1), ADD, S(f), Reject::field(codes::FIELD_RULE, field, 0));
    }
    assert_eq!(work(&x, &w).class_count, 0);
    x.request(1, person(1), ADD, S(fixed_cap(w, 1, Some(3))), 0);
    decide(&mut x, w, 1, no::accept::REFUSE);
    for key in [keys::class_terms(&w, 1), keys::nft_class(&w, 1)] {
        assert!(!records::exists(&x.s, &key).unwrap());
    }
}

#[test]
fn preserve_the_old_signed_fields_and_refuse_malformed_extensions_before_fees() {
    let mut x = Run::new();
    let base = builders::terms([0x41; 32], false, false);
    let f = extended(base.clone());
    assert_eq!(&f[..41], base.as_struct().unwrap());
    let old = chain_tx::schema::declaration_registry();
    let old_fields = old.fields("ClassAdd2Body").unwrap();
    let fields = chain_tx::beyond::classes::fields(ADD.0).unwrap();
    assert_eq!(old_fields.len(), 41);
    assert_eq!(fields.len(), 75);
    assert_eq!(&fields[..41], old_fields.as_slice());
    let prior = chain_tx::Rules::v1(actions::NET);
    assert!(!prior.accepts_op(ADD.0, ADD.1));
    assert!(matches!(Declaration::parse(&S(f.clone()),&prior),Err(e) if e.code==codes::UNKNOWN_VERSION));
    assert!(Declaration::parse(&base, &x.p.rules).is_err());
    for (field, value, bad) in [
        (44, N(3), 44),
        (50, N(1), 50),
        (51, N(8), 51),
        (52, N(1), 52),
        (53, N(1), 54),
        (56, N(1), 56),
        (57, N(1), 57),
        (58, N(1), 58),
        (60, N(1), 60),
        (63, N(1), 63),
        (69, L(vec![N(5), N(5)]), 69),
        (73, N(1), 73),
        (74, N(1), 74),
    ] {
        let mut variant = f.clone();
        variant[field - 1] = value;
        x.uncharged(1, person(1), ADD, S(variant), Reject::field(codes::FIELD_RULE, bad, 0));
    }
}

#[test]
fn signed_serial_limit_is_a_class_option_and_charged_refusals_leave_no_rows() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    let mut f = serial(w);
    x.request(2, person(2), ADD, S(f.clone()), codes::NOT_AUTHORIZED_FOR_OBJECT);
    f[41] = N(1);
    x.request(1, person(1), ADD, S(f.clone()), 0x3801);
    assert_eq!(work(&x, &w).class_count, 0);
    for k in [keys::nft_class(&w, 1), keys::class_terms(&w, 1), life::class_life(&w, 1)] {
        assert!(!records::exists(&x.s, &k).unwrap());
    }
    f[41] = N(0);
    let before = classes::commitment(&x.s, &w, 0).unwrap();
    x.request(1, person(1), ADD, S(f), 0);
    let a = work(&x, &w);
    assert_eq!((a.class_count, a.unbounded_classes), (1, 1));
    let c = row(&x, &w, 1);
    assert_eq!((c.supply_rule, c.cap, c.per_mint_max), (SERIAL, 0, 2));
    let l = life(&x, &w, 1);
    assert_eq!((l.period_ms, l.max_per_period, l.period_anchor_ms), (DAY, 2, T));
    assert_eq!(l.term_on_state, 255);
    assert_ne!(classes::commitment(&x.s, &w, 1).unwrap(), before);
    let t = x.s.get(&keys::class_terms(&w, 1)).unwrap().unwrap();
    assert_eq!(&t[..7], &[0x17, 0x41, 0, 1, 0, 2, 0]);
    assert_eq!(t.len(), 164);
    assert!(t[7..].iter().all(|b| *b == 0));
}

#[test]
fn work_mask_seat_votes_and_limits_share_one_signed_declaration() {
    let mut x = Run::new();
    let p = auth::PartyIn { kind: 5, class_index: 1, a: 6667, b: 1500, ms: 1_000, ..Default::default() };
    let w = create(&mut x, Some((1 << 12, vec![S(p.to_fields())])));
    let mut f = extended(builders::terms(w, false, false));
    x.request(1, person(1), ADD, S(f.clone()), 0x3801);
    f[1] = N(12);
    f[3] = N(SEATS.into());
    f[4] = N(0);
    f[10] = N(2);
    f[24] = N(0x0a);
    f[41] = N((DAY * 2).into());
    f[43] = N(DAY.into());
    f[51] = N(2);
    f[55] = N((T + 1).into());
    f[63] = N(2);
    f[64] = N(1);
    f[66] = N(1);
    x.request(1, person(1), ADD, S(f.clone()), 0x380c);
    f[55] = N(T.into());
    f[49] = N(1);
    x.request(1, person(1), ADD, S(f.clone()), 0x3453);
    f[49] = N(255);
    f[46] = N(2);
    x.request(1, person(1), ADD, S(f.clone()), 0x3802);
    f[46] = N(0);
    x.request(1, person(1), ADD, S(f), 0);
    let l = life(&x, &w, 1);
    assert_eq!((l.seats, l.life_flags, l.grid_ms, l.term_ms), (2, 2, DAY, DAY * 2));
    assert_eq!(row(&x, &w, 1).per_identity_cap, 1);
    assert_eq!(identity::no_grant(&x.s, &x.p.rules, &w, 1).unwrap(), 0x0a);
    let t = x.s.get(&keys::class_terms(&w, 1)).unwrap().unwrap();
    assert_eq!(&t[4..7], &[0, 0x0e, 0x0a]);
    let limits = keys::KeyBuilder::new(0x1b44).b32(&class_id(&w, 1)).build();
    assert!(records::exists(&x.s, &limits).unwrap());
    decide(&mut x, w, 1, no::accept::REFUSE);
    for k in [keys::nft_class(&w, 1), keys::class_terms(&w, 1), life::class_life(&w, 1), limits] {
        assert!(!records::exists(&x.s, &k).unwrap());
    }
}

fn mint_limited(x: &mut Run, w: B32, q: u64, want: u16) {
    let S(mut fields) = builders::mint(w, 1, addr(2), q).to_value() else { unreachable!() };
    fields.push(auth::empty());
    x.request(1, person(1), (0x1408, 2), S(fields), want);
}

fn destroy(x: &mut Run, w: B32, serial: u64) {
    let op = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial, quantity: 1 });
    x.request(2, ZERO32, (0x140a, 1), op.to_value(), 0);
}

#[test]
fn serial_issuance_obeys_the_per_mint_limit_period_and_exclusive_close() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    x.request(1, person(1), ADD, S(serial(w)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let mint = builders::mint(w, 1, addr(2), 1);
    x.request(1, person(1), (0x1408, 1), mint.to_value(), codes::BAD_ENUM);
    mint_limited(&mut x, w, 3, codes::LIMIT);
    mint_limited(&mut x, w, 2, 0);
    destroy(&mut x, w, 1);
    x.now = T + DAY - 1;
    mint_limited(&mut x, w, 1, 0x380d);
    assert_eq!(life(&x, &w, 1).period_minted, 2);
    x.now += 1;
    mint_limited(&mut x, w, 1, 0);
    let l = life(&x, &w, 1);
    assert_eq!((l.period_index, l.period_minted), (1, 1));
    x.request(1, person(1), CLOSE, close(w, auth::empty()), 0);
    let cutoff = row(&x, &w, 1).closes_ms;
    x.now = cutoff - 1;
    mint_limited(&mut x, w, 1, 0);
    let before = life(&x, &w, 1);
    x.now = cutoff;
    mint_limited(&mut x, w, 1, codes::CLASS_CLOSED);
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned), (4, 1));
    assert_eq!(life(&x, &w, 1), before);
}

#[test]
fn burning_an_undated_seat_frees_capacity_but_not_the_lifetime_issue_cap() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    let mut f = extended(builders::terms(w, false, false));
    f[3] = N(SEATS.into());
    f[4] = N(3);
    f[51] = N(2);
    x.request(1, person(1), ADD, S(f), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    mint_limited(&mut x, w, 2, 0);
    x.now += DAY;
    mint_limited(&mut x, w, 1, 0x3808);
    destroy(&mut x, w, 1);
    mint_limited(&mut x, w, 1, 0);
    destroy(&mut x, w, 2);
    mint_limited(&mut x, w, 1, codes::SUPPLY_CAP);
    let c = row(&x, &w, 1);
    assert_eq!((c.minted, c.burned, c.cap), (3, 2, 3));
    assert_eq!(x.holding(w, 2).quantity, 1);
}

#[test]
fn signed_window_and_attested_earn_bind_the_original_fields_to_new_roles() {
    let mut x = Run::new();
    let p = auth::PartyIn { kind: 5, class_index: 1, a: 6667, b: 2000, ms: 1_000, ..Default::default() };
    let w = create(&mut x, Some((0x3ff, vec![S(p.to_fields())])));
    let mut f = extended(builders::terms(w, false, false));
    f[1] = N(10);
    f[3] = N(2);
    f[5] = N((T - DAY).into());
    f[6] = N(T.into());
    f[11] = N(1);
    f[12] = N(1_000_000_000_000_000_000);
    f[17] = N(2);
    x.request(1, person(1), ADD, S(f.clone()), 0x3415);
    f[6] = N((T + DAY).into());
    x.request(1, person(1), ADD, S(f), 0);
    let c = row(&x, &w, 1);
    assert_eq!((c.start_ms, c.end_ms, c.pay_asset, c.price), (T - DAY, T + DAY, x.cur(), 10u128.pow(18)));
    assert_eq!(life(&x, &w, 1).life_flags, 2);
    let mut next = extended(builders::terms(w, false, false));
    next[1] = N(11);
    next[3] = N(EARNED.into());
    next[10] = N(2);
    next[54] = S(vec![N(1), b([0x62; 32]), N(1), N(0), N(0), N(0)]);
    x.request(1, person(1), ADD, S(next.clone()), 0x1002);
    next[54] = S(vec![N(2), z(), N(0), N(0), N(0), N(1)]);
    next[56] = N(1);
    x.request(1, person(1), ADD, S(next), 0);
    let l = life(&x, &w, 2);
    assert_eq!((l.earn_kind, l.earn_party, l.life_flags), (2, 1, 1));
}

#[test]
fn pooled_lifetime_and_untimed_legacy_class_use_distinct_markers() {
    let mut x = Run::new();
    let p = auth::PartyIn { kind: 5, class_index: 1, a: 6000, b: 2000, ms: 1_000, ..Default::default() };
    let w = create(&mut x, Some((0x13ff, vec![S(p.to_fields())])));
    let mut f = builders::terms(w, true, false);
    x.request(1, person(1), (0x1411, 2), f.clone(), 0);
    assert_eq!(life(&x, &w, 1).life_flags, 2);
    let mut pool = extended(builders::pooled(w, false));
    pool[42] = N((T + DAY).into());
    x.request(1, person(1), ADD, S(pool), 0);
    assert_eq!(life(&x, &w, 2).term_end_ms, T + DAY);
    decide(&mut x, w, 2, no::accept::ACCEPT);
    assert_eq!(work(&x, &w).status, Work::OPEN);
    let S(ref mut first) = f else { unreachable!() };
    first[1] = N(10);
    // A new vault can be declared only in a draft.
    x.request(1, person(1), ADD, S(extended(S(first.clone()))), codes::WORK_NOT_OPEN);
    first[23] = N(0);
    x.request(1, person(1), ADD, S(extended(f)), 0);
    assert_eq!(work(&x, &w).class_count, 3);
    let mint = builders::mint(w, 3, addr(1), 1);
    let mut body = mint.to_value().as_struct().unwrap().to_vec();
    body.push(auth::empty());
    x.request(1, person(1), (0x1408, 2), S(body), 0);
    assert_eq!(row(&x, &w, 3).minted, 1);
}

const CLOSE: (u16, u16) = (0x1412, 2);
const CANCEL: (u16, u16) = (0x1415, 3);

fn close(w: B32, approval: Value) -> Value {
    S(vec![b(w), N(1), approval])
}
fn cancel(w: B32, approval: Value) -> Value {
    S(vec![N(1), b(w), N(2), N(1), N(255), approval, z()])
}

#[test]
fn work_office_cancellations_identify_only_pending_work_powers_or_mode() {
    use chain_tx::beyond::classes::cancellation;
    let mut x = Run::new();
    let w = create(&mut x, None);
    let body = |slot, index, author| S(vec![N(1), b(w), N(slot), N(index), N(author), auth::empty(), z()]);
    for (slot, index, author) in [(1, 1, 255), (1, 4, 1), (1, 7, 0), (1, 13, 255), (6, 0, 255)] {
        let c = cancellation(&body(slot, index, author), &x.p.rules).unwrap();
        assert_eq!((c.slot, c.index, c.creator), (slot as u8, index as u8, author as u8));
    }
    for (slot, index, author, code, field) in [
        (1, 0, 255, codes::BAD_ENUM, 4),
        (1, 14, 255, codes::BAD_ENUM, 4),
        (1, 3, 255, codes::FIELD_RULE, 4),
        (1, 10, 1, codes::FIELD_RULE, 5),
        (6, 1, 255, codes::FIELD_RULE, 4),
        (6, 0, 0, codes::FIELD_RULE, 5),
    ] {
        x.uncharged(1, person(1), CANCEL, body(slot, index, author), Reject::field(code, field, 0));
    }
}

#[test]
fn only_the_original_person_using_another_wallet_can_cancel_a_personal_closure() {
    use chain_exec::membership;
    let mut x = Run::new();
    let creator = person(1);
    membership::bind(&mut x.s, &creator, &wallet(11).address(), membership::VIA_JOINED, 2, x.height, x.p.ptdh())
        .unwrap();
    let w = create(&mut x, None);
    x.request(1, creator, ADD, S(serial(w)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let stop = close(w, auth::empty());
    let undo = cancel(w, auth::empty());
    for (slot, origin) in [(2, b([4; 32])), (7, z()), (8, b([1; 32]))] {
        let S(mut invalid) = undo.clone() else { unreachable!() };
        invalid[2] = N(slot);
        invalid[6] = origin;
        x.uncharged(1, creator, CANCEL, S(invalid), Reject::field(codes::FIELD_RULE, 7, 0));
    }
    x.request(2, person(2), CLOSE, stop.clone(), codes::POWER_NOT_HELD);
    x.request(1, creator, CLOSE, stop.clone(), 0);
    let c = row(&x, &w, 1);
    assert_eq!((c.closes_ms, c.close_by, c.close_wallet), (T + 7 * DAY, creator, addr(1)));
    assert_eq!(work(&x, &w).unbounded_classes, 0);
    x.request(1, creator, CLOSE, stop.clone(), codes::NO_CHANGE);
    x.request(1, creator, CANCEL, undo.clone(), codes::CANCEL_SAME_WALLET);
    x.request(2, person(2), CANCEL, undo.clone(), codes::POWER_NOT_HELD);
    x.request(11, creator, CANCEL, undo.clone(), 0);
    let c = row(&x, &w, 1);
    assert_eq!((c.closes_ms, c.close_by, c.close_wallet), (0, ZERO32, ZERO32));
    assert_eq!(work(&x, &w).unbounded_classes, 1);
    x.request(11, creator, CANCEL, undo.clone(), codes::ACT_NOT_PENDING);
    x.request(1, creator, CLOSE, stop, 0);
    x.now = T + 7 * DAY;
    x.request(11, creator, CANCEL, undo, codes::ACT_NOT_PENDING);
    assert_eq!(work(&x, &w).unbounded_classes, 0);
}

fn approved(set: B32, w: B32, pair: (u16, u16), seq: u64) -> (Value, B32) {
    let until = T + DAY;
    let approval = |votes| S(vec![N(2), N(0), z(), N(seq.into()), N(until.into()), L(votes)]);
    let (body, field) = if pair == CLOSE { (close(w, approval(vec![])), 3) } else { (cancel(w, approval(vec![])), 6) };
    let act = auth::act_hash(&w, pair.0, pair.1, no::power::MINT, &body, field).unwrap();
    (approval(set_votes(set, w, &act, until)), act)
}

fn set_votes(set: B32, w: B32, act: &B32, until: u64) -> Vec<Value> {
    set_votes_on(&actions::NET, set, w, act, until)
}

fn set_votes_on(network: &B32, set: B32, w: B32, act: &B32, until: u64) -> Vec<Value> {
    let digest = auth::set_digest(network, &set, &w, act, until);
    [2, 3]
        .into_iter()
        .enumerate()
        .map(|(member, signer)| {
            let sig = wallet(signer).sign(&digest);
            S(vec![
                N(member as u128),
                Value::Bytes(sig[..32].to_vec()),
                Value::Bytes(sig[32..64].to_vec()),
                N(sig[64].into()),
            ])
        })
        .collect()
}

fn collective_work(x: &mut Run, no_export: bool) -> (B32, B32) {
    let set_id =
        x.pay(1, 0x1464, S(vec![N(2), L(vec![b(person(2)), b(person(3)), b(person(4))]), Value::Bytes(vec![])]));
    let set = ids::object_id(&set_id, 0, 0x1767);
    let party = auth::PartyIn { kind: 2, reference: set, ..Default::default() };
    let Op::WorkCreate(mut a) = builders::work(addr(1)) else { unreachable!() };
    a.mutability = no::mutability::FROZEN;
    a.no_export = no_export.into();
    let mut f = a.to_fields();
    f[11] = L(vec![S(vec![N(1), N(5), N(0), N(1)]), S(vec![N(2), N(1), N(1), N(0)])]);
    f.extend([N(1), N(0x03ff), L(vec![S(party.to_fields())])]);
    let created = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&created, 0, ids::kind::WORK);
    (w, set)
}

#[test]
fn a_courier_and_a_previous_approval_cannot_cancel_a_collective_closure() {
    use chain_exec::handlers::beyond::authority::spent_key;
    let mut x = Run::new();
    let (w, set) = collective_work(&mut x, false);
    x.request(1, person(1), ADD, S(serial(w)), 0);
    decide(&mut x, w, 1, no::accept::ACCEPT);
    let (start, start_act) = approved(set, w, CLOSE, 41);
    let (undo, undo_act) = approved(set, w, CANCEL, 42);
    let prior = work(&x, &w).provenance_root;
    x.request(7, person(7), CANCEL, cancel(w, undo.clone()), codes::ACT_NOT_PENDING);
    assert_eq!(work(&x, &w).provenance_root, prior);
    assert!(!records::exists(&x.s, &spent_key(&w, &undo_act)).unwrap());
    x.request(1, person(1), (0x1412, 1), S(vec![b(w), N(1)]), codes::POWER_NOT_HELD);
    x.request(7, person(7), CLOSE, close(w, auth::empty()), 0x3803);
    x.request(7, person(7), CLOSE, close(w, start.clone()), 0);
    let c = row(&x, &w, 1);
    assert_eq!((c.close_by, c.close_wallet, c.closes_ms), (set, ZERO32, T + 7 * DAY));
    assert!(records::exists(&x.s, &spent_key(&w, &start_act)).unwrap());
    let S(mut legacy) = cancel(w, auth::empty()) else { unreachable!() };
    legacy.truncate(5);
    x.request(7, person(7), (0x1415, 1), S(legacy), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.request(7, person(7), CANCEL, cancel(w, auth::empty()), 0x3803);
    x.request(8, person(8), CANCEL, cancel(w, undo.clone()), 0);
    assert_eq!(row(&x, &w, 1).closes_ms, 0);
    assert_eq!(work(&x, &w).unbounded_classes, 1);
    assert!(records::exists(&x.s, &spent_key(&w, &undo_act)).unwrap());
    x.request(7, person(7), CLOSE, close(w, start), 0x3804);
    let (again, _) = approved(set, w, CLOSE, 43);
    x.request(9, person(9), CLOSE, close(w, again), 0);
    x.request(7, person(7), CANCEL, cancel(w, undo), 0x3804);
    assert_eq!(row(&x, &w, 1).closes_ms, T + 7 * DAY);
    assert_eq!(work(&x, &w).unbounded_classes, 0);
}

#[test]
fn a_unit_term_starts_only_on_entry_by_a_fired_edge() {
    let mut x = Run::new();
    let w = create(&mut x, Some((0x3fff, vec![])));
    // A holder can enter state one. An outside action can enter two.
    // The only way into state three is a lazy time transition.
    let entries = [(0, 1, 3, 0), (0, 2, 8, 0), (1, 3, 10, 50)];
    let states = L(vec![S(vec![z(), z(), N(0)]); 4]);
    let edges =
        L(entries.iter().map(|&(from, to, trigger, arg)| S(vec![N(from), N(to), N(trigger), N(arg), z()])).collect());
    let sources = L(entries.iter().map(|&(from, ..)| N(1 << from)).collect());
    let zeroes = L(vec![N(0); entries.len()]);
    let machine = S(vec![b(w), N(2), states, edges, N(0), sources, zeroes.clone(), L(vec![]), zeroes]);
    x.request(1, person(1), (0x1432, 2), machine, 0);
    let mut f = extended(builders::terms(w, false, false));
    f[41] = N(DAY.into());
    for target in [3, 4] {
        f[49] = N(target);
        x.request(1, person(1), ADD, S(f.clone()), 0x3453);
    }
    for (i, (target, expected, flags)) in [(0, 255, 0), (1, 1, 0), (2, 2, 4)].into_iter().enumerate() {
        f[49] = N(target);
        x.request(1, person(1), ADD, S(f.clone()), 0);
        let l = life(&x, &w, i as u8 + 1);
        assert_eq!((l.term_on_state, l.life_flags), (expected, flags));
    }
    let mut earned = extended(builders::terms(w, false, false));
    earned[3] = N(EARNED.into());
    earned[54] = S(vec![N(3), z(), N(0), N(4), N(1), N(0)]);
    x.request(1, person(1), ADD, S(earned.clone()), codes::NOT_FOUND);
    earned[54] = S(vec![N(3), z(), N(0), N(1), N(4), N(0)]);
    x.request(1, person(1), ADD, S(earned.clone()), 0x3453);
    earned[54] = S(vec![N(3), z(), N(0), N(1), N(1), N(0)]);
    x.request(1, person(1), ADD, S(earned), 0);
    let granted = life(&x, &w, 4);
    assert_eq!((granted.earn_kind, granted.earn_class, granted.earn_state), (3, 1, 1));
    decide(&mut x, w, 4, no::accept::ACCEPT);
}

#[test]
fn recipe_output_keeps_the_original_sale_handler_with_a_new_period_limit() {
    let mut x = Run::new();
    let w = create(&mut x, None);
    let mut f = extended(builders::terms(w, false, false));
    f[3] = N(no::supply::RECIPE.into());
    f[52] = N(DAY.into());
    f[53] = N(1);
    x.uncharged(1, person(1), ADD, S(f.clone()), Reject::field(codes::FIELD_RULE, 12, 0));
    f[11] = N(no::sale::RECIPE.into());
    f[64] = N(1);
    f[67] = N(1);
    x.request(1, person(1), ADD, S(f), 0);
    let declared = row(&x, &w, 1);
    assert_eq!((declared.supply_rule, declared.sale_handler, declared.cap), (no::supply::RECIPE, no::sale::RECIPE, 10));
    let l = life(&x, &w, 1);
    assert_eq!((l.period_anchor_ms, l.period_ms, l.max_per_period), (T, DAY, 1));
}

const COIN: u128 = 1_000_000_000_000_000_000;

fn dated_open(x: &mut Run, w: B32, numbered: bool) {
    dated(x, w, numbered);
    decide(x, w, 1, no::accept::ACCEPT);
}

pub(super) fn dated(x: &mut Run, w: B32, numbered: bool) {
    use super::fund::cash::vault;
    let cur = x.cur();
    x.pay(1, 0x1880, vault(w, cur, 1, 1));
    let mut f = extended(builders::pooled(w, false));
    f[4] = N(17);
    if numbered {
        f[9] = N(no::numbering::AT_MINT.into());
    }
    f[34] = N(3);
    f[72] = N(2);
    f[73] = N(3000);
    x.request(1, person(1), ADD, S(f.clone()), 0x3898);
    f[72] = N(1);
    x.request(1, person(1), ADD, S(f), 0);
    let dated =
        S(vec![N(2), N(0), N(0), N(4), b(chain_tx::hash::uint_word(1)), N(0), N(10_000), N(0), N(0), N(0), N(0)]);
    let rest = S(vec![N(4), N(0), N(0), N(1), b(person(4)), N(0), N(0), N(0), N(0), N(0), N(0)]);
    let order = S(vec![b(w), N(1), N(1000), N(255), N(255), N(255), L(vec![dated, rest]), auth::empty()]);
    x.pay(1, 0x188b, order);
}

pub(super) fn schedule(x: &mut Run, w: B32, run: u128, n: u128) {
    use super::fund::cash::amount;
    let cur = x.cur();
    let account = ids::derived_id(&w, 1, 0x1b40);
    let balance = |x: &Run| money::balance(&x.s, HolderKind::Escrow, &account, &cur).unwrap();
    x.pay(2, 0x1881, amount(w, 1, cur, n));
    assert_eq!(balance(x), n);
    x.pay(3, 0x188c, S(vec![b(w), N(1), N(run), N(2)]));
    assert_eq!(balance(x), 0);
}

pub(super) fn dated_issue(x: &mut Run) -> B32 {
    let w = create(x, Some((0x03ff, vec![])));
    dated_open(x, w, false);
    let dates = keys::KeyBuilder::new(0x1b47).b32(&class_id(&w, 1)).build();
    let initial = x.s.get(&dates).unwrap().unwrap();
    assert_eq!(initial.as_slice(), [0x1b, 0x47, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    let mint = builders::mint(w, 1, addr(1), 2);
    let S(mut fields) = mint.to_value() else { unreachable!() };
    fields.push(auth::empty());
    x.request(1, person(1), (0x1408, 2), S(fields), 0);
    w
}

#[test]
fn an_order_funds_a_dated_pot_before_its_holders_can_collect() {
    let mut x = Run::new();
    let cur = x.cur();
    let w = dated_issue(&mut x);
    let class = class_id(&w, 1);
    let balance = |x: &Run, id: &B32| money::balance(&x.s, HolderKind::Escrow, id, &cur).unwrap();
    let dates = keys::KeyBuilder::new(0x1b47).b32(&class).build();
    let initial = x.s.get(&dates).unwrap().unwrap();
    assert_eq!(initial.as_slice(), [0x1b, 0x47, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    let claim = || S(vec![L(vec![S(vec![b(w), N(1)])])]);
    let before = x.cash(1);
    for (run, n) in [(1, 2 * COIN), (2, 5 * COIN)] {
        schedule(&mut x, w, run, n);
    }
    let scheduled = x.s.get(&dates).unwrap().unwrap();
    assert_eq!(&scheduled[4..8], 1u32.to_be_bytes());
    assert_eq!(&scheduled[8..16], (T + 3000).to_be_bytes());
    assert_eq!(&scheduled[16..32], (7 * COIN).to_be_bytes());
    assert_eq!(row(&x, &w, 1).patron_index, 0);
    assert_eq!(balance(&x, &class), 7 * COIN);
    x.now = T + 2999;
    x.attempt(1, 0x1451, claim(), codes::NO_CHANGE);
    assert_eq!(x.s.get(&dates).unwrap().unwrap(), scheduled);
    x.now += 1;
    x.pay(1, 0x1451, claim());
    assert_eq!(balance(&x, &class), 0);
    assert_eq!(x.cash(1), before + 7 * COIN);
    assert_eq!(row(&x, &w, 1).patron_index, 7 * COIN * 1_000_000_000 / 2);
    let mut folded = initial;
    *folded.last_mut().unwrap() = 1;
    assert_eq!(x.s.get(&dates).unwrap().unwrap(), folded);
    x.attempt(1, 0x1451, claim(), codes::NO_CHANGE);
    assert_eq!(x.cash(1), before + 7 * COIN);
}

fn receipt(x: &Run, id: &B32) -> chain_exec::typed::Receipt {
    typed::get(&x.s, &keys::receipt(id)).unwrap()
}

fn expiry_budget(x: &Run, id: &B32, at: u64) -> u64 {
    use chain_exec::items;
    use chain_tx::work::nft as work;
    let quote = items::ItemCosts::of(&x.p).cost(&items::receipt_end(id, at));
    assert_eq!(quote, work::receipt_end(x.p.rules.prices()) + 3_200);
    quote
}

#[test]
fn returning_receipts_do_not_earn_from_a_date_while_the_units_were_pending() {
    for expire in [false, true] {
        let mut x = Run::new();
        let w = create(&mut x, Some((0x03ff, vec![])));
        dated_open(&mut x, w, false);
        let S(mut mint) = builders::mint(w, 1, addr(1), 2).to_value() else { unreachable!() };
        mint.push(auth::empty());
        x.request(1, person(1), (0x1408, 2), S(mint), 0);
        schedule(&mut x, w, 1, 6 * COIN);
        let cur = x.cur();
        money::credit(&mut x.s, HolderKind::Address, &addr(11), &cur, BAL).unwrap();
        let transfer = Op::NftTransfer(no::NftTransfer {
            work_id: w,
            class_index: 1,
            serial: 0,
            quantity: 1,
            recipient_kind: no::recipient::ADDRESS,
            recipient: addr(11),
            as_receipt: no::as_receipt::LAND,
            fee: 0,
        });
        let tx = x.request(1, ZERO32, (0x1409, 1), transfer.to_value(), 0);
        let id = ids::receipt_id(&tx, 1);
        let r = receipt(&x, &id);
        assert_eq!(r.origin, chain_exec::typed::Receipt::TRANSFER);
        assert_eq!(row(&x, &w, 1).pending_qty, 1);
        assert_eq!(x.holding(w, 1).quantity, 1);
        let before = x.cash(1);
        if expire {
            let cost = expiry_budget(&x, &id, r.expires_ms);
            let end = (r.expires_ms / DAY + 1) * DAY;
            x.queue(end - 1);
            assert_eq!(row(&x, &w, 1).patron_index, 0);
            assert!(x.queue(end).work >= cost);
        } else {
            x.now = T + 3000;
            x.request(11, ZERO32, (0x1414, 1), S(vec![L(vec![b(id)])]), 0);
        }
        assert!(!records::exists(&x.s, &keys::receipt(&id)).unwrap());
        let class = row(&x, &w, 1);
        assert_eq!(class.pending_qty, 0);
        let index = 6 * COIN * 1_000_000_000;
        assert_eq!(class.patron_index, index);
        let h = x.holding(w, 1);
        assert_eq!((h.quantity, h.patron_checkpoint), (2, index / 2));
        let burn = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 0, quantity: 1 });
        x.request(1, ZERO32, (0x140a, 1), burn.to_value(), 0);
        assert_eq!(row(&x, &w, 1).burned, 1);
        assert_eq!(x.cash(1), before + 6 * COIN);
        assert_eq!(x.holding(w, 1).patron_checkpoint, index);
    }
}

#[test]
fn a_maximum_numbered_mint_prepays_each_expiry_and_never_pays_the_courier() {
    check_maximum_numbered_mint(Run::new());
    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    check_maximum_numbered_mint(Run::with_rules(10, clock.rules_at(slot).unwrap().clone()));
}

fn collective_issue(x: &mut Run, w: B32, set: B32, to: u8, quantity: u64) -> B32 {
    let until = T + DAY;
    let body = |votes| {
        let S(mut fields) = builders::mint(w, 1, addr(to), quantity).to_value() else { unreachable!() };
        fields.push(S(vec![N(2), N(0), z(), N(to.into()), N(until.into()), L(votes)]));
        S(fields)
    };
    let act = auth::act_hash(&w, 0x1408, 2, 1, &body(vec![]), 7).unwrap();
    let votes = set_votes_on(&x.p.network_id, set, w, &act, until);
    x.request(6, person(6), (0x1408, 2), body(votes), 0)
}

pub(super) fn pending_collective(x: &mut Run, numbered: bool) -> (B32, B32, B32) {
    let (w, set) = collective_work(x, true);
    dated_open(x, w, numbered);
    collective_issue(x, w, set, 7, 1);
    schedule(x, w, 1, 6 * COIN);
    let held = |x: &mut Run, to| ids::receipt_id(&collective_issue(x, w, set, to, 1), 1);
    (w, held(x, 11), held(x, 12))
}

fn check_maximum_numbered_mint(mut x: Run) {
    let (w, set) = collective_work(&mut x, true);
    dated_open(&mut x, w, true);
    let cur = x.cur();
    money::credit(&mut x.s, HolderKind::Address, &addr(11), &cur, BAL).unwrap();
    // A dated order skips an empty class. Put the payment aside while
    // the first unit exists, then destroy it before the record date.
    collective_issue(&mut x, w, set, 7, 1);
    schedule(&mut x, w, 1, 6 * COIN);
    let dates = keys::KeyBuilder::new(0x1b47).b32(&class_id(&w, 1)).build();
    assert_eq!(x.s.get(&dates).unwrap().unwrap().len(), 36);
    let burn = Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial: 1, quantity: 1 });
    x.request(7, ZERO32, (0x140a, 1), burn.to_value(), 0);
    let tx = collective_issue(&mut x, w, set, 11, 16);
    assert_eq!(row(&x, &w, 1).pending_qty, 16);
    let first = ids::receipt_id(&tx, 1);
    let r = receipt(&x, &first);
    assert_eq!(r.origin, chain_exec::typed::Receipt::MINT_AUTH);
    let cost = expiry_budget(&x, &first, r.expires_ms);
    let end = (r.expires_ms / DAY + 1) * DAY;
    let before = x.cash(6);
    assert!(x.queue(end).work >= 16 * cost);
    let c = row(&x, &w, 1);
    assert_eq!((c.pending_qty, c.burned, c.minted, c.patron_index), (0, 17, 17, 0));
    assert_eq!(x.cash(6), before);
    assert_eq!(x.holding(w, 6).quantity, 0);
    let pot = class_id(&w, 1);
    let folded = x.s.get(&dates).unwrap().unwrap();
    assert_eq!(&folded[4..], &[0, 0, 0, 0, 0, 0, 0, 1]);
    assert_eq!(money::balance(&x.s, HolderKind::Escrow, &pot, &cur).unwrap(), 6 * COIN);
    for k in 1..=16 {
        assert!(!records::exists(&x.s, &keys::receipt(&ids::receipt_id(&tx, k))).unwrap());
    }
}
