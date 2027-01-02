//! These operations go through ordinary signed admission on the private clock.
//! Work, classes, the set and every approval come from the named wallets.
use super::*;
use chain_exec::{
    handlers::{beyond::authority as auth, network, nft},
    typed::Covenant,
};
use chain_tx::{
    beyond::authority::{self as wire, PartyIn},
    codes,
    hash::{keccak256, uint_word},
};

const MANIFEST: B32 = [0x54; 32];
const CREATE: (u16, u16) = (0x1407, 2);
const MINT: (u16, u16) = (0x1408, 2);

fn declaration(holder: u8, p: PartyIn) -> Value {
    let share = || no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(1), bps: 10_000 };
    let mut v = no::WorkCreate {
        creators: vec![person(1)],
        content_root: [0x35; 32],
        manifest_hash: MANIFEST,
        storage_grade: 3,
        mutability: no::mutability::FROZEN,
        has_controller: 1,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        rights: no::Rights { basis: 1, ..Default::default() },
        delay_days: 7,
        primary_split: vec![share()],
        resale_split: vec![share()],
        ..Default::default()
    }
    .to_fields();
    v[11] = L(vec![S(vec![N(1), N(holder.into()), N(0), N(1)]), S(vec![N(2), N(1), N(1), N(0)])]);
    v.extend([N(1), N(0x03ff), L(vec![S(p.to_fields())])]);
    S(v)
}

pub(super) fn set(x: &mut Run) -> B32 {
    let id = x.pay(1, 0x1464, S(vec![N(2), L(vec![b(person(2)), b(person(3)), b(person(4))]), Value::Bytes(vec![])]));
    ids::object_id(&id, 0, 0x1767)
}

fn draft(x: &mut Run, holder: u8, p: PartyIn) -> B32 {
    let id = x.request(1, person(1), CREATE, declaration(holder, p.clone()), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    let t = auth::terms(&x.s, &w).unwrap();
    assert_eq!((t.profile, t.features), (1, 0x03ff));
    assert_eq!(t.parties, [auth::Party::from(&p)]);
    let row = x.s.get(&auth::terms_key(&w)).unwrap().unwrap();
    assert_eq!(&row[..5], &[0x1b, 1, 0, 2, 1]);
    assert_eq!(&row[5..37], &[0; 32]);
    let terms = &row[37..];
    assert_eq!(terms.len(), 13 + 171);
    assert_eq!(&terms[..13], &[0x1b, 1, 0, 1, 1, 0, 0, 3, 255, 0, 0, 0, 1]);
    assert!(auth::declared(&x.s, &w).unwrap());
    assert_eq!(auth::terms_hash(&x.s, &w).unwrap(), keccak256(terms));
    let cov: Covenant = typed::get(&x.s, &keys::covenant(&w)).unwrap();
    assert_eq!(cov.powers[0].reference, uint_word(1));
    assert_eq!(cov.powers[1].reference, ZERO32);
    w
}

fn open(x: &mut Run, w: B32) {
    open_class(x, w, no::numbering::AT_MINT);
}

fn open_class(x: &mut Run, w: B32, numbering: u8) {
    add_class(x, w, numbering);
    accept(x, w);
}

fn add_class(x: &mut Run, w: B32, numbering: u8) {
    add_with_cap(x, w, numbering, 10);
}

fn add_with_cap(x: &mut Run, w: B32, numbering: u8, cap: u64) {
    x.request(
        1,
        person(1),
        (0x1411, 1),
        S(no::ClassAdd {
            work_id: w,
            role: no::role::EDITION,
            variation: no::variation::IDENTICAL,
            numbering,
            supply_rule: no::supply::FIXED,
            cap,
            binding: no::binding::FREE,
            gift_rule: no::gift::FREE,
            ..Default::default()
        }
        .to_fields()),
        0,
    );
}

fn approval_fields(w: B32) -> Vec<Value> {
    no::CreatorAccept {
        work_id: w,
        manifest_hash: MANIFEST,
        class_count: 1,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    }
    .to_fields()
}

pub(super) fn accept(x: &mut Run, w: B32) {
    let mut approve = approval_fields(w);
    let commitment = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    approve.push(b(commitment));
    x.request(1, person(1), (0x1410, 2), S(approve), 0);
}

#[test]
fn a_declared_work_opens_only_against_the_complete_draft() {
    let mut x = Run::new();
    let w = draft(&mut x, 9, PartyIn { kind: 1, reference: person(2), ..Default::default() });
    let key = auth::terms_key(&w);
    let original = x.s.get(&key).unwrap().unwrap();
    let pre_class = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    add_class(&mut x, w, no::numbering::AT_MINT);
    let after = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    assert_ne!(pre_class, after);
    let mut fields = approval_fields(w);
    x.request(1, person(1), (0x1410, 1), S(fields.clone()), codes::STALE_VERSION);
    fields.push(b(pre_class));
    x.request(1, person(1), (0x1410, 2), S(fields), codes::STALE_VERSION);
    assert_eq!(chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap(), after);
    let pending = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&pending[..5], &[0x1b, 1, 0, 2, 5]);
    assert_eq!(pending[5..], original[5..]);
    accept(&mut x, w);
    assert_eq!(typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap().status, Work::OPEN);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), original[37..]);
}

fn original_mint(w: B32, to: u8, n: u64) -> Vec<Value> {
    no::NftMint {
        work_id: w,
        class_index: 1,
        mints: vec![no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient: addr(to), quantity: n }],
        ..Default::default()
    }
    .to_fields()
}

fn mint(w: B32, to: u8, n: u64, a: Value) -> Value {
    let mut v = original_mint(w, to, n);
    v.push(a);
    S(v)
}

fn signed(set: B32, w: B32, qty: u64, nonce: u64, until: u64, signers: &[(u8, u8)]) -> (Value, B32) {
    signed_for(&actions::NET, set, w, qty, nonce, until, signers)
}

fn signed_for(
    network_id: &B32,
    set: B32,
    w: B32,
    qty: u64,
    nonce: u64,
    until: u64,
    signers: &[(u8, u8)],
) -> (Value, B32) {
    let auth = |entries| S(vec![N(2), N(0), z(), N(nonce.into()), N(until.into()), L(entries)]);
    let act = wire::act_hash(&w, 0x1408, 2, 1, &mint(w, 7, qty, auth(vec![])), 7).unwrap();
    (auth(approvals_for(network_id, set, w, &act, until, signers)), act)
}

pub(super) fn approvals(set: B32, w: B32, act: &B32, until: u64, signers: &[(u8, u8)]) -> Vec<Value> {
    approvals_for(&actions::NET, set, w, act, until, signers)
}

fn approvals_for(network_id: &B32, set: B32, w: B32, act: &B32, until: u64, signers: &[(u8, u8)]) -> Vec<Value> {
    let digest = wire::set_digest(network_id, &set, &w, act, until);
    signers
        .iter()
        .map(|(member, i)| {
            let sig = wallet(*i).sign(&digest);
            S(vec![
                N((*member).into()),
                Value::Bytes(sig[..32].to_vec()),
                Value::Bytes(sig[32..64].to_vec()),
                N(sig[64].into()),
            ])
        })
        .collect()
}

fn root(x: &Run, w: B32) -> B32 {
    typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap().provenance_root
}

#[test]
fn creation_rejects_an_unresolved_or_ineligible_party_and_restores_the_declaration_fee() {
    let mut x = Run::new();
    let before = x.principal_cash(1);
    for (holder, kind, reference, code) in [
        (5, 2, [0x77; 32], codes::NOT_FOUND),
        (9, 1, network::account(), 0x3802),
        (9, 1, [0x77; 32], codes::TARGET_INACTIVE),
    ] {
        let b = declaration(holder, PartyIn { kind, reference, ..Default::default() });
        let id = x.request(1, person(1), CREATE, b, code);
        let w = ids::object_id(&id, 0, ids::kind::WORK);
        for k in [keys::work(&w), keys::covenant(&w), auth::terms_key(&w)] {
            assert_eq!(x.s.get(&k).unwrap(), None);
        }
        assert_eq!(x.principal_cash(1), before);
    }
}

#[test]
fn a_named_person_alone_may_exercise_the_declared_mint_power() {
    let mut x = Run::new();
    let w = draft(&mut x, 9, PartyIn { kind: 1, reference: person(2), ..Default::default() });
    open(&mut x, w);
    x.request(2, person(2), (0x1408, 1), S(original_mint(w, 7, 1)), 0x3803);
    x.request(1, person(1), MINT, mint(w, 7, 1, wire::empty()), codes::POWER_NOT_HELD);
    let before = root(&x, w);
    x.request(2, person(2), MINT, mint(w, 7, 1, wire::empty()), 0);
    assert_eq!(x.unit(w, 1).holder, addr(7));
    assert_eq!(root(&x, w), before);
}

#[test]
fn only_the_signed_set_can_authorize_one_exact_mint_and_only_once() {
    let mut x = Run::new();
    let set = set(&mut x);
    let w = draft(&mut x, 5, PartyIn { kind: 2, reference: set, ..Default::default() });
    open(&mut x, w);
    let before = root(&x, w);
    let end = T + DAY;
    let two = &[(0, 2), (1, 3)];
    let (a, act) = signed(set, w, 1, 65, end, two);
    let k = auth::spent_key(&w, &act);
    x.request(1, person(1), (0x1408, 1), S(original_mint(w, 7, 1)), 0x3803);
    x.request(1, person(1), MINT, mint(w, 7, 1, wire::empty()), 0x3803);
    for (sender, entries) in [
        (1, &[(0, 2)][..]),         // one of two
        (2, &[(0, 2)][..]),         // counts its own signature twice
        (6, &[(0, 2), (1, 4)][..]), // member at the wrong index
        (6, &[(0, 2), (3, 3)][..]), // index outside this set
    ] {
        let (bad, same) = signed(set, w, 1, 65, end, entries);
        assert_eq!(act, same);
        x.request(sender, person(sender), MINT, mint(w, 7, 1, bad), codes::SET_APPROVAL);
    }
    x.request(6, person(6), MINT, mint(w, 8, 1, a.clone()), codes::SET_APPROVAL);
    let (late, _) = signed(set, w, 1, 67, T, two);
    x.request(6, person(6), MINT, mint(w, 7, 1, late), 0x100e);
    // Authorization succeeds first, then the class limit aborts the mint.
    let (too_many, failed) = signed(set, w, 11, 66, end, two);
    x.request(6, person(6), MINT, mint(w, 7, 11, too_many), codes::SUPPLY_CAP);
    assert_eq!(x.s.get(&auth::spent_key(&w, &failed)).unwrap(), None);
    assert_eq!(x.s.get(&k).unwrap(), None);
    assert_eq!(root(&x, w), before);
    let tx = x.request(6, person(6), MINT, mint(w, 7, 1, a.clone()), 0);
    assert_eq!(x.unit(w, 1).holder, addr(7));
    let spent = [&[0x1b, 9, 0, 1][..], &T.to_be_bytes(), &0x1408u16.to_be_bytes(), &person(6)].concat();
    assert_eq!(x.s.get(&k).unwrap(), Some(spent.clone()));
    let event = nft::event_root(&before, 83, T, &tx, &set, &act, 1 + 256 * 5, 2);
    assert_eq!(root(&x, w), event);
    x.request(8, person(8), MINT, mint(w, 7, 1, a), 0x3804);
    assert_eq!(x.s.get(&k).unwrap(), Some(spent));
    assert_eq!(root(&x, w), event);
    // A member already signed its own transaction, so one other member suffices.
    let (second, act2) = signed(set, w, 1, 66, end, &[(1, 3)]);
    assert_ne!(act, act2);
    x.request(2, person(2), MINT, mint(w, 7, 1, second), 0);
    assert_eq!(x.unit(w, 2).holder, addr(7));
}

fn writer_spec(i: u8, scope: u8) -> Value {
    use Value::Int as I;
    S(vec![
        N(scope.into()),
        N(1),
        N(0),
        I(0),
        I(10),
        I(0),
        N(0),
        N(0),
        N(0),
        N(i.into()),
        N(0),
        N(0),
        N(0),
        I(0),
        I(0),
        I(0),
        I(0),
        b([i; 32]),
    ])
}

fn field(w: B32, i: u8, unit: u64, n: i128, a: Value) -> Value {
    S(vec![b(w), N(i.into()), N(u128::from(unit != 0)), N(unit.into()), N(1), Value::Int(n), z(), N(0), a])
}

#[test]
fn fields_follow_the_pinned_group_and_the_current_unit_then_record_a_collective_act_on_the_unit() {
    use chain_tx::wave_ops::{GroupCreate, GroupReplace, Member};
    let mut x = Run::new();
    let set = set(&mut x);
    let group = x.request(
        1,
        person(1),
        (0x0401, 1),
        S(GroupCreate {
            visibility: 1,
            predicate_mode: 1,
            includes: vec![Member { kind: 1, value: person(3) }],
            ..Default::default()
        }
        .to_fields()),
        0,
    );
    let group = ids::object_id(&group, 0, ids::kind::GROUP);
    let S(mut fields) = declaration(9, PartyIn { kind: 1, reference: person(2), ..Default::default() }) else {
        unreachable!()
    };
    fields[18] = N(0x0bff);
    let L(parties) = &mut fields[19] else { unreachable!() };
    for p in [
        PartyIn { kind: 6, class_index: 1, serial: 1, ..Default::default() },
        PartyIn { kind: 9, class_index: 1, ..Default::default() },
        PartyIn { kind: 10, reference: group, a: 1, ..Default::default() },
        PartyIn { kind: 2, reference: set, ..Default::default() },
    ] {
        parties.push(S(p.to_fields()));
    }
    let id = x.request(1, person(1), CREATE, S(fields), 0);
    let w = ids::object_id(&id, 0, ids::kind::WORK);
    let specs = L(vec![writer_spec(2, 1), writer_spec(3, 1), writer_spec(4, 1), writer_spec(5, 2)]);
    x.pay(1, 0x1804, S(vec![b(w), specs]));
    open(&mut x, w);
    // Replacing the group's live version must not change the pinned party.
    x.request(
        1,
        person(1),
        (0x0402, 1),
        S(GroupReplace {
            group_id: group,
            expected_version: 1,
            predicate_mode: 1,
            includes: vec![Member { kind: 1, value: person(5) }],
            ..Default::default()
        }
        .to_fields()),
        0,
    );
    x.attempt(5, 0x1805, field(w, 2, 0, 1, wire::empty()), 0x1004);
    x.pay(3, 0x1805, field(w, 2, 0, 1, wire::empty()));
    assert_eq!(auth::party_principal(&x.s, &w, 2, T).unwrap(), ZERO32);
    x.attempt(7, 0x1805, field(w, 0, 0, 1, wire::empty()), 0x3807);
    x.request(2, person(2), MINT, mint(w, 7, 1, wire::empty()), 0);
    assert_eq!(auth::party_principal(&x.s, &w, 2, T).unwrap(), person(7));
    x.attempt(2, 0x1805, field(w, 0, 0, 1, wire::empty()), 0x1004);
    x.pay(7, 0x1805, field(w, 0, 0, 1, wire::empty()));
    let by_serial = |serial| S(vec![N(9), N(serial), z(), N(0), N(0), L(vec![])]);
    x.attempt(7, 0x1805, field(w, 1, 0, 1, wire::empty()), 0x3803);
    x.attempt(7, 0x1805, field(w, 1, 0, 1, by_serial(2)), 0x3807);
    x.attempt(4, 0x1805, field(w, 1, 0, 1, by_serial(1)), 0x1004);
    x.pay(7, 0x1805, field(w, 1, 0, 1, by_serial(1)));
    let work_before = root(&x, w);
    let unit_before = x.unit(w, 1).history_root;
    let until = T + DAY;
    let by_set = |rows| S(vec![N(2), N(0), z(), N(42), N(until.into()), L(rows)]);
    let auth_field = |value, power| {
        let act = wire::act_hash(&w, 0x1805, 1, power, &field(w, 3, 1, value, by_set(vec![])), 9).unwrap();
        let rows = approvals(set, w, &act, until, &[(0, 2), (1, 3)]);
        (field(w, 3, 1, value, by_set(rows)), act)
    };
    // Party approval for a write has power 0, even if a mint also used this set.
    x.attempt(6, 0x1805, auth_field(1, 1).0, codes::SET_APPROVAL);
    let (out_of_bounds, bad) = auth_field(11, 0);
    x.attempt(6, 0x1805, out_of_bounds, 0x380a);
    assert!(!records::exists(&x.s, &auth::spent_key(&w, &bad)).unwrap());
    assert_eq!(x.unit(w, 1).history_root, unit_before);
    let (write, act) = auth_field(1, 0);
    let tx = x.pay(6, 0x1805, write);
    let authorized = nft::event_root(&unit_before, 83, T, &tx, &set, &act, 5, 2);
    let changed = nft::event_root(&authorized, 84, T, &tx, &person(6), &ZERO32, 3, 1);
    assert_eq!(x.unit(w, 1).history_root, changed);
    assert_eq!(root(&x, w), work_before);
    assert!(records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
}

#[path = "authority/receipts.rs"]
mod receipts;

#[test]
fn only_the_signed_winner_of_the_named_round_can_authorize_that_mint() {
    let mut x = Run::new();
    x.funded_day();
    let decision = super::waves::open_ranked(&mut x);
    let w = draft(&mut x, 3, PartyIn { kind: 3, reference: decision, a: 1, min_score: 333, ..Default::default() });
    open(&mut x, w);
    let a = |at: u64, entry: B32| S(vec![N(3), N(at.into()), b(entry), N(8), N((T + 3 * DAY).into()), L(vec![])]);
    let act = wire::act_hash(&w, 0x1408, 2, 1, &mint(w, 7, 1, a(0, ZERO32)), 7).unwrap();
    let (time, id) = super::waves::win(&mut x, decision, act);
    let before = root(&x, w);
    for (at, entry, to) in [(time - DAY, id, 7), (time, [21; 32], 7), (time, id, 6)] {
        x.request(6, person(6), MINT, mint(w, to, 1, a(at, entry)), 0x3805);
        assert!(!records::exists(&x.s, &auth::spent_key(&w, &act)).unwrap());
        assert_eq!(root(&x, w), before);
    }
    let tx = x.request(6, person(6), MINT, mint(w, 7, 1, a(time, id)), 0);
    assert_eq!(x.unit(w, 1).mint_ref, id);
    let after = nft::event_root(&before, 83, time, &tx, &decision, &act, 1 + 256 * 3, 3);
    assert_eq!(root(&x, w), after);
    x.request(8, person(8), MINT, mint(w, 7, 1, a(time, id)), 0x3804);
    assert_eq!(root(&x, w), after);
}

#[path = "authority/ballots.rs"]
mod ballots;

#[path = "authority/office.rs"]
mod office;

#[test]
fn one_signed_set_authorization_covers_sixteen_numbered_units() {
    let mut x = Run::new();
    let id = set(&mut x);
    let w = draft(&mut x, 5, PartyIn { kind: 2, reference: id, ..Default::default() });
    add_with_cap(&mut x, w, no::numbering::AT_MINT, 16);
    accept(&mut x, w);
    let (a, h) = signed(id, w, 16, 1, T + DAY, &[(0, 2), (1, 3)]);
    let tx = x.request(6, person(6), MINT, mint(w, 7, 16, a), 0);
    let expected =
        nft::event_root(&ZERO32, nft::event::MINTED, T, &tx, &addr(7), &ZERO32, nft::class_quantity(1, 1), 0);
    for serial in 1..=16 {
        let unit = x.unit(w, serial);
        assert_eq!((unit.holder, unit.mint_ref, unit.history_root), (addr(7), ZERO32, expected));
    }
    assert!(records::exists(&x.s, &auth::spent_key(&w, &h)).unwrap());
}

#[path = "authority/attested.rs"]
mod attested;
#[path = "authority/declarations.rs"]
mod declarations;
#[path = "authority/firing.rs"]
mod firing;
pub(crate) use declarations::{first_chain_calendar, first_chain_with_handles};
