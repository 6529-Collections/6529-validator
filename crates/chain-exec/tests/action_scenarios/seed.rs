use super::{nft_builders::*, *};
use chain_state::state::StateWrite;
use chain_tx::{nft_ops::*, nft_works as op, ops::Op};
#[path = "seed/retirement.rs"]
mod retirement;
const NETWORK: B32 = [0x99; 32];
fn service(s: &mut State, parts: &[&[u8]], data: &[u8]) {
    let k = [&[0xe1, 9][..], &parts.concat()].concat();
    s.set(&k, [&[0xe1, 9, 0, 1][..], data].concat()).unwrap();
}

impl Run {
    fn original(&mut self, op: Op) -> B32 {
        self.request(1, person(1), (op.code(), 1), op.to_value(), 0)
    }
}

fn scripted(x: &mut Run) -> B32 {
    let id = ids::object_id(&x.original(work(addr(1))), 0, ids::kind::WORK);
    let blob = vec![0; 3072];
    let leaf = Abi::tagged("6529.NftBlobLeaf.v1").uint(0).bytes32(&chain_tx::hash::keccak256(&blob)).hash();
    x.pay(1, op::BLOB_PUT, S(vec![N(1), N(3072), b(leaf), N(0), Value::Bytes(blob), L(vec![])]));
    let script = Abi::tagged("6529.NftBlob.v1").bytes32(&x.cur()).uint(1).uint(3072).bytes32(&leaf).hash();
    x.pay(1, op::SCRIPT_SET, S(vec![b(id), N(1), b(script), b(ROOT), b(MANIFEST), L(vec![])]));
    id
}

fn network(x: &mut Run) {
    service(
        &mut x.s,
        &[&[1], &NETWORK],
        &[&[1][..], &T.to_be_bytes(), &60000u64.to_be_bytes(), &1u64.to_be_bytes(), &60000u64.to_be_bytes()].concat(),
    );
}

fn seed_terms(id: B32, class: u8) -> Value {
    S(vec![b(id), N(class.into()), N(1), b(NETWORK), N(8), z(), N(0), z()])
}

#[test]
fn refusing_the_draft_removes_seed_terms_even_for_the_next_class() {
    let mut x = Run::new();
    let id = scripted(&mut x);
    network(&mut x);
    x.pay(1, op::SEED_TERMS_SET, seed_terms(id, 1));
    x.original(class(id, true));
    x.pay(1, op::SEED_TERMS_SET, seed_terms(id, 2));
    let keys = [1, 2].map(|c| keys::KeyBuilder::new(0x1733).b32(&id).u8(c).build());
    for k in &keys {
        assert!(x.s.get(k).unwrap().is_some());
    }
    decide(&mut x, id, 1, accept::REFUSE);
    for k in &keys {
        assert!(x.s.get(k).unwrap().is_none());
    }
}

#[test]
fn canonical_class_seed_needs_both_finalized_height_and_service_output() {
    let mut x = Run::new();
    let id = scripted(&mut x);
    let terms = || seed_terms(id, 1);
    let key = keys::KeyBuilder::new(0x1733).b32(&id).u8(1).build();
    x.attempt(1, op::SEED_TERMS_SET, terms(), 0x345b);
    assert!(x.s.get(&key).unwrap().is_none());
    network(&mut x);
    x.attempt(2, op::SEED_TERMS_SET, terms(), chain_tx::codes::NOT_AUTHORIZED_FOR_OBJECT);
    x.pay(1, op::SEED_TERMS_SET, terms());
    let row = x.s.get(&key).unwrap().unwrap();
    assert_eq!((key.len(), row.len()), (35, 209));
    assert_eq!(&row[..5], &[0x17, 0x33, 0, 1, 1]);
    assert_eq!(&row[5..37], &NETWORK);
    assert!(x.s.get(&keys::KeyBuilder::new(0xe103).b32(&id).u8(1).build()).unwrap().is_none());
    x.original(class(id, true));
    x.original(Op::CreatorAccept(CreatorAccept {
        work_id: id,
        manifest_hash: MANIFEST,
        class_count: 1,
        floor: floor::ALWAYS_RECORDED,
        accept: accept::ACCEPT,
    }));
    let minted = x.height;
    x.original(mint(id, 1, addr(1), 1));
    assert_eq!(x.unit(id, 1).seed_state, 1);
    let key = keys::KeyBuilder::new(0x1734).b32(&id).u8(1).u64(1).build();
    let pending = x.s.get(&key).unwrap().unwrap();
    assert_eq!((key.len(), pending.len()), (43, 190));
    assert_eq!(&pending[..5], &[0x17, 0x34, 0, 1, 1]);
    assert_eq!(&pending[5..37], &NETWORK);
    assert_eq!(&pending[37..45], &2u64.to_be_bytes());
    assert_eq!(&pending[45..53], &minted.to_be_bytes());
    let refs = keys::KeyBuilder::new(0x1c04).b32(&NETWORK).u64(2).build();
    let count = x.s.get(&refs).unwrap().unwrap();
    assert_eq!((refs.len(), count.len()), (42, 12));
    assert_eq!(&count[..4], &[0x1c, 4, 0, 1]);
    assert_eq!(&count[4..], &1u64.to_be_bytes());
    assert!(x.s.get(&keys::KeyBuilder::new(0xe104).b32(&id).u8(1).u64(1).build()).unwrap().is_none());
    assert!(x.s.get(&keys::KeyBuilder::new(0xe109).u8(5).b32(&NETWORK).u64(2).build()).unwrap().is_none());
    x.now += DAY;
    let finish = || S(vec![b(id), N(1), L(vec![N(1)])]);
    x.attempt(2, op::SEED_FINALIZE, finish(), 0x345c);
    let unit = ids::derived_id(&ids::derived_id(&id, 1, 0x1710), 1, 0x1711);
    let round = 2u64.to_be_bytes();
    service(&mut x.s, &[&[2], &minted.to_be_bytes()], &(T + 1).to_be_bytes());
    service(&mut x.s, &[&[3], &NETWORK, &round], &[2]);
    x.attempt(2, op::SEED_FINALIZE, finish(), 0x345c);
    assert_eq!(x.s.get(&key).unwrap().unwrap(), pending);
    assert_eq!(x.s.get(&refs).unwrap().unwrap(), count);
    service(&mut x.s, &[&[4], &NETWORK, &round, b"NFT_SEED", &unit], &[7; 32]);
    let finalized = x.height;
    x.pay(2, op::SEED_FINALIZE, finish());
    let seeded = x.unit(id, 1);
    let done = x.s.get(&key).unwrap().unwrap();
    assert_eq!(done[4], 2);
    assert_eq!(&done[5..182], &pending[5..182]);
    assert_eq!(&done[182..], &finalized.to_be_bytes());
    assert!(x.s.get(&refs).unwrap().is_none());
    assert_eq!((seeded.seed_state, seeded.holder), (2, addr(1)));
    assert_ne!(seeded.seed, ZERO32);
    x.attempt(3, op::SEED_FINALIZE, finish(), chain_tx::codes::NO_CHANGE);
    assert_eq!(x.unit(id, 1).seed, seeded.seed);
}

fn no_export_work(x: &mut Run) -> B32 {
    let mut body = work(addr(1));
    let Op::WorkCreate(data) = &mut body else { unreachable!() };
    data.no_export = 1;
    data.mutability = mutability::FROZEN;
    ids::object_id(&x.original(body), 0, ids::kind::WORK)
}
fn decide(x: &mut Run, id: B32, count: u8, decision: u8) {
    x.original(Op::CreatorAccept(CreatorAccept {
        work_id: id,
        manifest_hash: MANIFEST,
        class_count: count,
        floor: floor::ALWAYS_RECORDED,
        accept: decision,
    }));
}

#[test]
fn signed_distribution_tracks_the_owner_at_the_time_of_payment() {
    let mut x = Run::new();
    let exportable = ids::object_id(&x.original(work(addr(1))), 0, ids::kind::WORK);
    x.request(1, person(1), (0x1411, 2), terms(exportable, false, true), 0x3496);
    let id = no_export_work(&mut x);
    let add = || terms(id, false, true);
    x.request(2, person(2), (0x1411, 2), add(), 0x1004);
    x.request(1, person(1), (0x1411, 2), add(), 0);
    decide(&mut x, id, 1, accept::ACCEPT);
    x.request(1, person(1), (0x1411, 2), add(), 0x3410);
    x.original(mint(id, 1, addr(1), 5));
    let unit = 10u128.pow(18);
    let asset = x.cur();
    let k = chain_exec::handlers::market::class_id(&id, 1);
    let escrow = |x: &Run| chain_exec::held_money::held(&x.s, &k, &asset).unwrap();
    let give = || S(vec![b(id), N(1), b(asset), N(5 * unit), N(5), N(5)]);
    let collect = || S(vec![L(vec![S(vec![b(id), N(1)])])]);
    let before = (x.cash(1), x.principal_cash(2), x.cash(3));
    x.pay(2, 0x1450, give());
    assert_eq!(escrow(&x), 5 * unit);
    assert_eq!(x.principal_cash(2), before.1 - 5 * unit);
    let gift = Op::NftTransfer(NftTransfer {
        work_id: id,
        class_index: 1,
        serial: 1,
        quantity: 1,
        recipient_kind: recipient::ADDRESS,
        recipient: addr(3),
        as_receipt: as_receipt::LAND,
        fee: 0,
    });
    x.request(1, ZERO32, (gift.code(), 1), gift.to_value(), 0);
    assert_eq!(x.unit(id, 1).holder, addr(3));
    assert_eq!(x.cash(1), before.0 + 5 * unit);
    assert_eq!(escrow(&x), 0);
    x.attempt(3, 0x1451, collect(), 0x100c);
    x.pay(2, 0x1450, give());
    x.pay(3, 0x1451, collect());
    assert_eq!(escrow(&x), 4 * unit);
    x.pay(1, 0x1451, collect());
    x.attempt(1, 0x1451, collect(), 0x100c);
    assert_eq!(escrow(&x), 0);
    assert_eq!(
        (x.cash(1), x.principal_cash(2), x.cash(3)),
        (before.0 + 9 * unit, before.1 - 10 * unit, before.2 + unit)
    );
}

#[test]
fn signed_vault_declaration_precedes_use_and_refusal_discards_terms() {
    let mut x = Run::new();
    let id = no_export_work(&mut x);
    let conflict = chain_tx::nft_rights::Declaration::parse(&terms(id, true, true), &x.p.rules);
    assert_eq!(conflict.err().unwrap().code, 0x010d);
    x.request(1, person(1), (0x1411, 2), terms(id, true, false), 0);
    x.request(1, person(1), (0x1411, 2), pooled(id, true), 0);
    let mut expected = vec![0x17, 0x41, 0, 1, 0, 1];
    expected.resize(164, 0);
    for c in 1..=2 {
        assert_eq!(x.s.get(&keys::class_terms(&id, c)).unwrap().as_deref(), Some(expected.as_slice()));
        assert!(x.s.get(&keys::KeyBuilder::new(0xe129).b32(&id).u8(c).build()).unwrap().is_none());
    }
    x.request(
        1,
        person(1),
        (0x144c, 1),
        S(vec![b(id), L(vec![S(vec![N(3), L(vec![S(vec![b(id), N(1)])])])]), N(0)]),
        0,
    );
    decide(&mut x, id, 2, accept::ACCEPT);
    x.original(mint(id, 1, addr(3), 2));
    x.original(mint(id, 2, addr(3), 8));
    let equip = || S(vec![b(id), N(1), N(1), N(3), b(id), N(1), N(2)]);
    x.pay(3, 0x1449, equip());
    assert_eq!(x.unit(id, 2).holder, ZERO32);
    let hash = x.unit(id, 1).vault_hash;
    let amounts = |n| S(vec![b(id), N(1), N(1), N(3), b(id), N(2), N(0), N(n)]);
    x.attempt(3, 0x1447, amounts(9), 0x3405);
    x.pay(3, 0x1447, amounts(5));
    assert_ne!(x.unit(id, 1).vault_hash, hash);
    x.pay(3, 0x1448, amounts(2));
    x.attempt(3, 0x1448, amounts(4), 0x347f);
    x.pay(3, 0x1448, amounts(3));
    let h: Holding = typed::get(&x.s, &keys::holding(&id, 2, &addr(3))).unwrap();
    assert_eq!((h.quantity, h.locked), (8, 0));
    assert_eq!(x.unit(id, 1).vault_hash, hash);
    x.pay(3, 0x144a, S(vec![b(id), N(1), N(1), N(3)]));
    assert_eq!(x.unit(id, 2).holder, addr(3));
    let other = no_export_work(&mut x);
    x.request(1, person(1), (0x1411, 2), terms(other, false, true), 0);
    x.request(1, person(1), (0x1411, 2), terms(other, true, false), 0);
    let root = chain_exec::handlers::market::class_id(&other, 1);
    let funds = [&[0x17, 0x50][..], &root].concat();
    let flag = keys::class_terms(&other, 2);
    assert_eq!(x.s.get(&flag).unwrap(), Some(expected));
    for key in [&funds, &flag] {
        assert!(x.s.get(key).unwrap().is_some())
    }
    decide(&mut x, other, 2, accept::REFUSE);
    for key in [&funds, &flag] {
        assert!(x.s.get(key).unwrap().is_none())
    }
}

#[test]
fn a_private_system_pot_cannot_supply_an_absent_registered_pot() {
    let clock = crate::authority::first_chain_calendar();
    let slot = clock.entries().last().unwrap().activation_slot;
    for mut x in [Run::new(), Run::with_rules(10, clock.rules_at(slot).unwrap().clone())] {
        let work = no_export_work(&mut x);
        let id = chain_exec::handlers::market::class_id(&work, 1);
        let old = keys::KeyBuilder::new(0xe12d).b32(&id).build();
        let current = keys::KeyBuilder::new(0x1750).b32(&id).build();
        // Presence would block declaration. Parsing the truncated row
        // would stop the block instead of reporting an absent pot.
        let stale = vec![0xe1, 0x2d, 0, 1];
        x.s.set(&old, stale.clone()).unwrap();
        x.request(1, person(1), (0x1411, 2), terms(work, false, true), 0);
        decide(&mut x, work, 1, accept::ACCEPT);
        x.original(mint(work, 1, addr(1), 2));
        let asset = x.cur();
        let amount = 2 * 10u128.pow(18);
        let give = || S(vec![b(work), N(1), b(asset), N(amount), N(2), N(2)]);
        let claim = || S(vec![L(vec![S(vec![b(work), N(1)])])]);
        let burn = Op::NftBurn(NftBurn { work_id: work, class_index: 1, serial: 1, quantity: 1 });
        let cash = x.cash(1);
        let payer = x.principal_cash(2);
        x.pay(2, 0x1450, give());
        let saved = x.s.get(&current).unwrap().unwrap();
        x.s.delete(&current).unwrap();
        x.attempt(2, 0x1450, give(), 0x3490);
        x.attempt(1, 0x1451, claim(), 0x3490);
        x.request(1, ZERO32, (burn.code(), 1), burn.to_value(), 0x3490);
        assert_eq!(x.holding(work, 1).quantity, 2);
        assert_eq!((x.cash(1), x.principal_cash(2)), (cash, payer - amount));
        assert_eq!(chain_exec::held_money::held(&x.s, &id, &asset).unwrap(), amount);
        x.s.set(&current, saved).unwrap();
        x.request(1, ZERO32, (burn.code(), 1), burn.to_value(), 0);
        assert_eq!(x.holding(work, 1).quantity, 1);
        assert_eq!(x.cash(1), cash + amount);
        assert_eq!(chain_exec::held_money::held(&x.s, &id, &asset).unwrap(), 0);
        assert_eq!(x.s.get(&old).unwrap(), Some(stale));
    }
}

pub(crate) fn funded_pot(x: &mut Run, quantity: u128) -> B32 {
    let id = no_export_work(x);
    x.request(1, person(1), (0x1411, 2), terms(id, false, true), 0);
    if quantity == 0 {
        decide(x, id, 1, accept::REFUSE);
    } else {
        decide(x, id, 1, accept::ACCEPT);
        x.original(mint(id, 1, addr(3), 2));
        x.pay(2, 0x1450, S(vec![b(id), N(1), b(x.cur()), N(quantity * 10u128.pow(18)), N(2), N(2)]));
    }
    id
}

#[test]
fn class_retirement_rehearsal_is_bounded_and_never_converts_balances() {
    use chain_exec::handlers::{market::class_id, nft_rights::pot::rehearse_retirement};
    use chain_exec::typed::Asset;
    let mut x = Run::new();
    let fake = x.cur();
    let new = ids::asset_6529();
    let coin = 10u128.pow(18);
    assert_eq!(fake, ids::asset_fake6529());
    typed::put(&mut x.s, &keys::asset(&fake), &Asset { issued: 10_000 * coin, ..Default::default() }).unwrap();
    let mut accounts = Vec::new();
    for quantity in [2, 0, 4] {
        let id = funded_pot(&mut x, quantity);
        accounts.push(class_id(&id, 1));
    }
    let separate = [0xab; 32];
    money::credit(&mut x.s, held_money::KIND, &accounts[0], &separate, 19).unwrap();
    let initial = x.s.roots();
    let prev = &x.p.rules;
    let past = prev.version + 1;
    let next = chain_tx::Rules {
        version: past,
        min_tx_rule_version: past,
        currency_asset: new,
        system_chunk_items: 1,
        ..prev.clone()
    };
    assert!(rehearse_retirement(&mut x.s, prev, prev, u64::MAX).is_err());
    let read = next.prices().read();
    assert_eq!(rehearse_retirement(&mut x.s, prev, &next, 4 * read).unwrap().next, 0);
    assert_eq!(initial, x.s.roots());
    for (i, amount) in [2, 0, 4].into_iter().enumerate() {
        let rec = Recorder::new(&x.s);
        let mut trial = chain_state::Overlay::new(&rec);
        let result = rehearse_retirement(&mut trial, prev, &next, 5 * read).unwrap();
        assert_eq!((result.next, result.end, result.burned), (i as u64 + 1, 3, amount * coin));
        assert!(result.work <= 5 * read);
        let diff = trial.into_diff();
        let mut keys = rec.keys();
        keys.extend(diff.keys().cloned());
        let (a, b) = x.s.roots();
        let mut witness = State::decode_witness(&x.s.witness(&keys).encode_witness(), &a, &b).unwrap();
        assert_eq!(rehearse_retirement(&mut witness, prev, &next, 5 * read).unwrap(), result);
        let mut restored = State::new();
        restored.apply(&x.s.entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect()).unwrap();
        assert_eq!(restored.roots(), (a, b));
        assert_eq!(rehearse_retirement(&mut restored, prev, &next, 5 * read).unwrap(), result);
        x.s.apply(&diff).unwrap();
        assert_eq!(restored.roots(), x.s.roots());
        assert_eq!(witness.roots(), x.s.roots());
        assert_eq!(held_money::held(&x.s, &accounts[i], &fake).unwrap(), 0);
        assert_eq!(held_money::held(&x.s, &accounts[i], &new).unwrap(), 0);
        assert_eq!(held_money::held(&x.s, &accounts[0], &separate).unwrap(), 19);
    }
    let done = x.s.roots();
    assert_eq!(rehearse_retirement(&mut x.s, prev, &next, u64::MAX).unwrap().burned, 0);
    assert_eq!(x.s.roots(), done);
    let asset: Asset = typed::get(&x.s, &keys::asset(&fake)).unwrap();
    assert_eq!(asset.burned, 6 * coin);
    assert_eq!(asset.issued, 10_000 * coin);
    assert!(x.s.get(&keys::asset(&new)).unwrap().is_none());
    println!("RETIRED|3|{}|{}", asset.burned, chain_tx::hash::hex(&done.0));
}
