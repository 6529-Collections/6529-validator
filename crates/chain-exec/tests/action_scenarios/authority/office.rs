//! A set's signed work, conservation log and two types of delayed act.
use super::*;
use chain_tx::content_ops::{act, object_kind, slot, HOLDER_PATH};

const END: (u16, u16) = (0x1406, 2);
const CHANGE: (u16, u16) = (0x140b, 2);
const CANCEL: (u16, u16) = (0x1415, 3);
const CARE: (u16, u16) = (0x1437, 2);

fn start() -> (Run, B32, B32) {
    let mut x = Run::new();
    let id = set(&mut x);
    let S(mut fields) = declaration(5, PartyIn { kind: 2, reference: id, ..Default::default() }) else {
        unreachable!()
    };
    fields[7] = N(no::mutability::PROPOSE.into());
    let L(powers) = &mut fields[11] else { unreachable!() };
    for k in [no::power::EDIT, no::power::CONSERVE, no::power::BIND_RELEASE] {
        powers.push(S(vec![N(k.into()), N(5), N(0), N(1)]));
    }
    let tx = x.request(1, person(1), CREATE, S(fields), 0);
    let w = ids::object_id(&tx, 0, ids::kind::WORK);
    open(&mut x, w);
    (x, id, w)
}

fn body(op: (u16, u16), fields: &[Value], auth: Value) -> Value {
    let mut f = fields.to_vec();
    f.push(auth);
    if op == CANCEL {
        f.push(z());
    }
    S(f)
}

fn sign(id: B32, w: B32, op: (u16, u16), power: u8, f: &[Value], nonce: u64) -> (Value, B32) {
    let expiry = T + 10 * DAY;
    let a = |rows| S(vec![N(2), N(0), z(), N(nonce.into()), N(expiry.into()), L(rows)]);
    let msg = body(op, f, a(vec![]));
    let hash = wire::act_hash(&w, op.0, op.1, power, &msg, f.len() as u32 + 1).unwrap();
    let rows = approvals(id, w, &hash, expiry, &[(0, 2), (1, 3)]);
    (body(op, f, a(rows)), hash)
}

fn end(w: B32, k: u8, c: u8) -> Vec<Value> {
    vec![N(object_kind::WORK.into()), b(w), N(k.into()), N(c.into())]
}

fn cancel(w: B32, slot: u8, k: u8, c: u8) -> Vec<Value> {
    vec![N(object_kind::WORK.into()), b(w), N(slot.into()), N(k.into()), N(c.into())]
}

fn change(w: B32, freeze: bool) -> Vec<Value> {
    let (action, m, r) = if freeze { (act::FREEZE, z(), z()) } else { (act::OFFER, b([74; 32]), b([75; 32])) };
    vec![b(w), N(action.into()), m, r, Value::Bytes(vec![]), z()]
}

fn care(w: B32, role: u8) -> Vec<Value> {
    vec![b(w), N(1), N(0), N(0), b([81; 32]), b([82; 32]), Value::Bytes(vec![]), N(role.into()), N(0), N(0), N(0), N(0)]
}

fn pending(x: &Run, w: B32, k: u8) -> (u64, B32, B32) {
    let cov: Covenant = typed::get(&x.s, &keys::covenant(&w)).unwrap();
    let e = cov.powers.iter().find(|v| v.power == k).unwrap();
    (e.ends_ms, e.act_by, e.act_wallet)
}

#[test]
fn a_renouncing_set_never_gives_the_courier_a_right_to_cancel() {
    let (mut x, id, w) = start();
    let k = no::power::EDIT;
    let quit = end(w, k, HOLDER_PATH);
    let undo = cancel(w, slot::POWER, k, HOLDER_PATH);
    let (quit1, hash) = sign(id, w, END, k, &quit, 1);
    let (undo1, spent) = sign(id, w, CANCEL, k, &undo, 2);
    // A fresh cancellation proof used too soon is still available later.
    x.request(6, person(6), CANCEL, undo1.clone(), codes::ACT_NOT_PENDING);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &spent)).unwrap());
    x.request(6, person(6), (END.0, 1), S(quit.clone()), 0x3803);
    x.request(6, person(6), END, body(END, &quit, wire::empty()), 0x3803);
    let before = root(&x, w);
    let tx = x.request(6, person(6), END, quit1.clone(), 0);
    let used = nft::event_root(&before, 83, T, &tx, &id, &hash, 1 + 5 * 256, 2);
    assert_eq!(
        root(&x, w),
        nft::event_root(&used, nft::event::POWER_ENDING, T, &tx, &id, &ZERO32, k.into(), (T + 7 * DAY).into())
    );
    assert_eq!(pending(&x, w, k), (T + 7 * DAY, id, ZERO32));
    x.request(6, person(6), (CANCEL.0, 1), S(undo.clone()), 0x3803);
    x.request(6, person(6), CANCEL, body(CANCEL, &undo, wire::empty()), 0x3803);
    x.request(7, person(7), CANCEL, undo1.clone(), 0);
    assert_eq!(pending(&x, w, k), (0, ZERO32, ZERO32));
    x.request(8, person(8), END, quit1, 0x3804);
    x.request(6, person(6), END, sign(id, w, END, k, &quit, 3).0, 0);
    x.request(7, person(7), CANCEL, undo1, 0x3804);
    assert_eq!(pending(&x, w, k), (T + 7 * DAY, id, ZERO32));
    x.now = T + 7 * DAY;
    x.request(7, person(7), CANCEL, sign(id, w, CANCEL, k, &undo, 4).0, codes::ACT_NOT_PENDING);
}

#[test]
fn offers_and_the_pending_freeze_are_distinct_signed_acts() {
    let (mut x, id, w) = start();
    let k = no::power::EDIT;
    let offer = change(w, false);
    let freeze = change(w, true);
    let (msg, _) = sign(id, w, CHANGE, k, &offer, 1);
    let (ice, hash) = sign(id, w, CHANGE, k, &freeze, 2);
    x.request(1, person(1), (CHANGE.0, 1), S(offer.clone()), 0x3803);
    x.request(1, person(1), CHANGE, body(CHANGE, &offer, wire::empty()), 0x3803);
    x.request(6, person(6), CHANGE, msg, 0);
    let v = typed::get::<typed::ContentVersion, _>(&x.s, &keys::content_version(&w, 2)).unwrap();
    assert_eq!((v.offered_by, v.manifest_hash), (person(6), [74; 32]));
    let (again, early) = sign(id, w, CHANGE, k, &offer, 3);
    x.request(6, person(6), CHANGE, again, codes::OFFER_EARLY);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &early)).unwrap());
    let before = root(&x, w);
    let tx = x.request(6, person(6), CHANGE, ice, 0);
    let used = nft::event_root(&before, 83, T, &tx, &id, &hash, 1 + 5 * 256, 2);
    assert_eq!(
        root(&x, w),
        nft::event_root(&used, nft::event::MODE_FREEZING, T, &tx, &id, &ZERO32, 0, (T + 7 * DAY).into())
    );
    let work = typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap();
    assert_eq!((work.mode_act_by, work.mode_act_wallet, work.next_mutability_ms), (id, ZERO32, T + 7 * DAY));
    let undo = cancel(w, slot::MODE_FREEZE, 0, HOLDER_PATH);
    x.request(6, person(6), CANCEL, body(CANCEL, &undo, wire::empty()), 0x3803);
    x.request(8, person(8), CANCEL, sign(id, w, CANCEL, k, &undo, 4).0, 0);
    let work = typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap();
    assert_eq!((work.mode_act_by, work.mode_act_wallet, work.next_mutability_ms), (ZERO32, ZERO32, 0));
}

#[test]
fn conservation_by_the_holder_and_creator_use_different_authorities() {
    let (mut x, id, w) = start();
    let k = no::power::CONSERVE;
    let f = care(w, 1);
    x.request(1, person(1), (CARE.0, 1), S(f.clone()), 0x3803);
    x.request(6, person(6), CARE, body(CARE, &f, wire::empty()), 0x3803);
    let (record, act) = sign(id, w, CARE, k, &f, 1);
    x.request(6, person(6), CARE, record.clone(), 0);
    assert!(records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
    x.request(8, person(8), CARE, record, 0x3804);
    let creator = care(w, 2);
    x.request(1, person(1), CARE, sign(id, w, CARE, k, &creator, 2).0, 0x3803);
    let own = body(CARE, &creator, wire::empty());
    x.request(6, person(6), CARE, own.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.request(1, person(1), CARE, own, 0);
    let care = typed::get::<typed::Care, _>(&x.s, &keys::care(&w)).unwrap();
    assert_eq!((care.event_count, care.paid_in, care.drawn), (2, 0, 0));
}
fn join_creator_wallet(x: &mut Run) {
    use chain_tx::{
        header::{SigEntry, ROLE_JOINER},
        ops::{IdentityJoin, Op},
    };
    x.funded_day();
    // The second key starts with a fee balance only. Both wallets sign its join.
    let cur = x.cur();
    money::credit(&mut x.s, HolderKind::Address, &addr(11), &cur, BAL).unwrap();
    let join = Op::IdentityJoin(IdentityJoin { wallet: wallet(11).address() });
    let mut t = x.signed_request(1, person(1), (join.code(), join.version()), join.to_value());
    let msg = t.tx_id().unwrap();
    t.signatures.push(SigEntry { role: ROLE_JOINER, ..wallet(11).entry(&msg) });
    x.submit_signed(1, t, Some(0), None, codes::Reject::header(codes::NONCE, 7));
}

#[test]
fn cancelling_a_creators_standing_ending_does_not_cancel_the_sets_ending() {
    let (mut x, id, w) = start();
    join_creator_wallet(&mut x);
    let k = no::power::EDIT;
    let holder = sign(id, w, END, k, &end(w, k, HOLDER_PATH), 1).0;
    x.request(6, person(6), END, holder, 0);
    let creator = body(END, &end(w, k, 0), wire::empty());
    x.request(2, person(2), END, creator.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.request(1, person(1), END, creator, 0);
    let key = keys::standing(&w, k, 0);
    assert!(records::exists(&x.s, &key).unwrap());
    let f = cancel(w, slot::POWER, k, 0);
    let c = body(CANCEL, &f, wire::empty());
    x.request(6, person(6), CANCEL, sign(id, w, CANCEL, k, &f, 2).0, 0x3803);
    x.request(1, person(1), CANCEL, c.clone(), codes::CANCEL_SAME_WALLET);
    x.request(11, person(1), CANCEL, c, 0);
    assert!(!records::exists(&x.s, &key).unwrap());
    assert_eq!(pending(&x, w, k), (T + 7 * DAY, id, ZERO32));
}

#[test]
fn the_original_power_cancel_still_requires_another_wallet() {
    use chain_tx::ops::Op;
    let mut x = Run::new();
    let Op::WorkCreate(mut a) = crate::nft_builders::work(addr(1)) else { unreachable!() };
    a.mutability = no::mutability::PROPOSE;
    for power in [no::power::EDIT, no::power::CONSERVE] {
        a.powers.push(no::PowerTerm { power, holder: no::holder::CREATOR, rule: 1 });
    }
    let id = x.request(1, person(1), (CREATE.0, 1), S(a.to_fields()), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    add_class(&mut x, w, no::numbering::AT_MINT);
    x.request(1, person(1), (0x1410, 1), S(approval_fields(w)), 0);
    assert!(!records::exists(&x.s, &auth::terms_key(&w)).unwrap());
    join_creator_wallet(&mut x);
    let k = no::power::EDIT;
    x.request(1, person(1), (CHANGE.0, 1), S(change(w, false)), 0);
    x.request(1, person(1), (CARE.0, 1), S(care(w, 1)), 0);
    x.request(1, person(1), (END.0, 1), S(end(w, k, HOLDER_PATH)), 0);
    let undo = S(cancel(w, slot::POWER, k, HOLDER_PATH));
    x.request(1, person(1), (CANCEL.0, 1), undo.clone(), codes::CANCEL_SAME_WALLET);
    x.request(2, person(2), (CANCEL.0, 1), undo.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(pending(&x, w, k), (T + 7 * DAY, person(1), addr(1)));
    x.request(11, person(1), (CANCEL.0, 1), undo.clone(), 0);
    assert_eq!(pending(&x, w, k), (0, ZERO32, ZERO32));
    x.request(11, person(1), (CANCEL.0, 1), undo, codes::ACT_NOT_PENDING);
}

#[test]
fn ending_release_authority_and_undoing_it_preserve_the_pending_release() {
    use crate::nft_compat::{approved, collective};
    let (mut x, w, id) = collective();
    let key = keys::class_terms(&w, 1);
    let original = x.s.get(&key).unwrap().unwrap();
    let (open, _) = approved(id, w, 1, None);
    let origin = x.request(1, person(1), (0x1446, 2), open, 0);
    let scheduled = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&scheduled[164..], &origin);
    let k = no::power::BIND_RELEASE;
    let renounce = sign(id, w, END, k, &end(w, k, HOLDER_PATH), 2).0;
    x.request(6, person(6), END, renounce, 0);
    assert_eq!(pending(&x, w, k), (T + 7 * DAY, id, ZERO32));
    assert_eq!(x.s.get(&key).unwrap().unwrap(), scheduled);
    let undo = cancel(w, slot::POWER, k, HOLDER_PATH);
    x.request(6, person(6), CANCEL, body(CANCEL, &undo, wire::empty()), 0x3803);
    x.request(5, person(5), CANCEL, sign(id, w, CANCEL, k, &undo, 3).0, 0);
    assert_eq!(pending(&x, w, k), (0, ZERO32, ZERO32));
    assert_eq!(x.s.get(&key).unwrap().unwrap(), scheduled);
    let (cancel_release, _) = approved(id, w, 4, Some(origin));
    x.request(5, person(5), CANCEL, cancel_release, 0);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), original);
}
