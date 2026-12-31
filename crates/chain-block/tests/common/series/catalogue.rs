//! Publish one work across the rule change. Reopen its endowment, issuer
//! records and numbered copies after both accepted and refused requests.
use super::*;
use chain_exec::typed::{Care, Owned};
use chain_state::records;
use chain_tx::{codes, ids, nft_works as op};

pub(crate) const CASE: Case = Case {
    name: "CATALOGUE",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[4, 7, 10, 13, 16, 20],
    durable: &[2, 5, 9, 15, 18, 22],
    blocks: 252,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    let id = life.create(false);
    assert_eq!(life.next(), cut);
    let mut edition = class(id, false);
    let Op::ClassAdd(data) = &mut edition else { unreachable!() };
    data.numbering = numbering::ON_CLAIM;
    life.old(1, edition);
    life.accept(1, id, 1);
    let minted = life.time();
    life.old(1, mint(id, 1, addr(2), 2));
    assert_eq!(read_work(life, id).status, Work::OPEN);

    endowment(life, id);
    attest(life, id);
    catalogue(life, id);
    number_copies(life, id, minted);
    for code in op::ENDOW_PAY..=op::INDIVIDUATE {
        assert!(life.ok.contains(&code) && life.refused.contains(&code), "{code:04X}");
    }
}

fn read_work(life: &Story<'_>, id: B32) -> Work {
    typed::get(&life.chain.state, &keys::work(&id)).unwrap()
}

// The principal pays the fee. The wallet pays into the endowment and
// receives draws, so these transfers need separate balance checks.
fn request(life: &mut Story<'_>, i: u8, code: u16, body: Value, expected: u16) -> B32 {
    let order = transaction(&life.chain, life.next(), i, person(i), (code, 1), body, expected);
    life.submit_signed(order, person(i), (0, 0))
}

fn endowment(life: &mut Story<'_>, id: B32) {
    let fund = ids::derived_id(&id, 0, 0x1739);
    let cur = life.cur();
    let held = |s: &Story<'_>| held_money::held(&s.chain.state, &fund, &cur).unwrap();
    let cash = |s: &Story<'_>, i| money::balance(&s.chain.state, HolderKind::Address, &addr(i), &cur).unwrap();
    let care = |s: &Story<'_>| typed::get::<Care, _>(&s.chain.state, &keys::care(&id)).unwrap();
    let (artist, donor) = (cash(life, 1), cash(life, 2));
    let pay = |amount| S(vec![b(id), N(amount)]);
    request(life, 2, op::ENDOW_PAY, pay(donor + 1), codes::INSUFFICIENT_BALANCE);
    assert_eq!((cash(life, 2), held(life), care(life).paid_in), (donor, 0, 0));
    request(life, 2, op::ENDOW_PAY, pay(100), 0);
    assert_eq!((cash(life, 2), held(life), care(life).paid_in), (donor - 100, 100, 100));

    let receipt = [0x45; 32];
    let terms =
        || S(vec![b(id), N(9), N(0), N(1), z(), b(receipt), Value::Bytes(vec![]), N(2), N(1), N(0), N(0), N(40)]);
    request(life, 1, op::CONSERVE, terms(), 0);
    request(life, 1, op::CONSERVE, terms(), codes::ALREADY_EXISTS);
    assert_eq!((care(life).event_count, care(life).families), (1, 1));

    // The receipt covers 40 in total, even when more money remains.
    let mut last_draw = 0;
    for (amount, expected, total) in [(25, 0, 25), (16, codes::ENDOW_BOUND, 25), (15, 0, 40)] {
        if expected == 0 {
            last_draw = life.time();
        }
        let draw = S(vec![b(id), N(2), N(amount), N(1), N(1), z(), b(receipt), N(0), N(0), N(40)]);
        request(life, 1, op::ENDOW_DRAW, draw, expected);
        assert_eq!((cash(life, 1), held(life)), (artist + total, 100 - total));
        let current = care(life);
        assert_eq!((current.event_count, current.drawn, current.last_artist_draw_ms), (1, total, last_draw));
        let row = records::read(&life.chain.state, &keys::nft_cons_event(&id, 1)).unwrap();
        assert_eq!(row[8], b(receipt));
        assert_eq!(row[13..], [N(40), N(total)]);
    }
}

fn attest(life: &mut Story<'_>, id: B32) {
    let bind = life.binding(id);
    let claim =
        || S(vec![N(1), b(id), N(0), N(0), N(2), b(bind), N(0), N(1), b(ROOT), z(), Value::Bytes(vec![]), N(255), z()]);
    let tx = request(life, 2, op::ATTEST, claim(), 0);
    let a = object_id(&tx, 0, 0x173b);
    let by = keys::nft_attest_by(&person(2), &id, 2);
    let list = keys::nft_attest_list(1, &id, 1);
    let row = |s: &Story<'_>| records::read(&s.chain.state, &keys::nft_attestation(&a)).unwrap();
    let issued = row(life);
    assert_eq!(issued[0], b(person(2)));
    assert_eq!(issued[7], b(bind));
    let duplicate = request(life, 2, op::ATTEST, claim(), codes::ATTEST_DUPLICATE);
    assert!(!records::exists(&life.chain.state, &keys::nft_attestation(&object_id(&duplicate, 0, 0x173b))).unwrap());
    assert_eq!(records::read(&life.chain.state, &by).unwrap(), vec![b(a), N(0)]);

    let show = || S(vec![b(a), N(1), N(255), z()]);
    request(life, 2, op::ACCEPT, show(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert!(!records::exists(&life.chain.state, &list).unwrap());
    assert_eq!(row(life), issued);
    request(life, 1, op::ACCEPT, show(), 0);
    let listed = row(life);
    assert_eq!(listed[13], N(1));
    let index = vec![L(vec![S(vec![b(a), b(person(2)), N(2)])])];
    assert_eq!(records::read(&life.chain.state, &list).unwrap(), index);

    let revoke = || S(vec![b(a), N(0)]);
    request(life, 1, op::REVOKE, revoke(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(row(life), listed);
    assert_eq!(records::read(&life.chain.state, &list).unwrap(), index);
    let revoked = life.time();
    request(life, 2, op::REVOKE, revoke(), 0);
    assert!(!records::exists(&life.chain.state, &by).unwrap());
    assert!(!records::exists(&life.chain.state, &list).unwrap());
    assert_eq!(row(life)[11..14], [N(revoked.into()), N(1), N(0)]);
}

fn catalogue(life: &mut Story<'_>, id: B32) {
    let creator = person(1);
    let mut when = 0;
    for (note, expected) in [([12; 32], 0), ([12; 32], codes::NO_CHANGE), ([13; 32], 0)] {
        let before = read_work(life, id);
        if expected == 0 {
            when = life.time();
        }
        request(life, 1, op::CATALOGUE, S(vec![b(id), N(1), b(note)]), expected);
        let work = read_work(life, id);
        if expected == 0 {
            assert_ne!(work.provenance_root, before.provenance_root);
        } else {
            assert_eq!(work, before);
        }
        let s = &life.chain.state;
        assert_eq!(
            records::read(s, &keys::nft_catalogue(&creator, &id)).unwrap(),
            vec![N(1), N(when.into()), b(note), N(0)]
        );
        assert_eq!(records::read(s, &keys::nft_catalogue_at(&creator, 0)).unwrap(), vec![b(id)]);
        assert_eq!(records::read(s, &keys::nft_count(2, &creator, 0)).unwrap(), vec![N(1)]);
    }
}

fn number_copies(life: &mut Story<'_>, id: B32, minted: u64) {
    let item = || S(vec![b(id), N(1)]);
    let holding = keys::holding(&id, 1, &addr(2));
    let owned = keys::owned(Owned::WORK, &id, &addr(2));
    request(life, 1, op::INDIVIDUATE, item(), codes::INSUFFICIENT_HOLDING);
    assert!(!records::exists(&life.chain.state, &keys::unit(&id, 1, 1)).unwrap());
    assert_eq!(typed::get::<Holding, _>(&life.chain.state, &holding).unwrap().quantity, 2);
    for serial in [1, 2] {
        request(life, 2, op::INDIVIDUATE, item(), 0);
        let unit = life.unit(id, 1, serial);
        assert_eq!((unit.holder, unit.acquired_ms, unit.status), (addr(2), minted, Unit::HELD));
        let s = &life.chain.state;
        assert_eq!(typed::get::<Holding, _>(s, &holding).unwrap().quantity, 2 - serial);
        assert_eq!(typed::get::<Owned, _>(s, &owned).unwrap().quantity, 2);
        assert_eq!(records::read(s, &keys::nft_count(1, &id, 1)).unwrap(), vec![N(serial.into())]);
    }
    request(life, 2, op::INDIVIDUATE, item(), codes::INSUFFICIENT_HOLDING);
    assert!(!records::exists(&life.chain.state, &keys::unit(&id, 1, 3)).unwrap());
    assert_eq!(typed::get::<Owned, _>(&life.chain.state, &owned).unwrap().quantity, 2);
}
