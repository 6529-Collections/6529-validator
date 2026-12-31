//! Two requests store the same file. The first earns one base unit a day.
//! The provider collects it together with a payment that covers the fee.
use super::*;
use chain_state::state::StateView;

fn copies(life: &mut Story<'_>, file: &File) -> [B32; 2] {
    let [cid, root, size] = file.version();
    let body = S(vec![cid, root, size, N(1), N(0), z(), z(), N(0)]);
    let ids = [2, 3].map(|number| {
        let tx = submit(life, 1, st::CREATE, body.clone(), 0, (0, 0));
        let id = object_id(&tx, 0, keys::family::STORE);
        assert_eq!(numbers::id_of(&life.chain.state, 15, &ZERO32, number).unwrap(), id);
        id
    });
    assert_ne!(ids[0], ids[1]);
    let [a, b] = ids.map(|id| life.chain.state.get(&keys::st_store(&id)).unwrap().unwrap());
    assert_eq!(a, b);
    ids
}

fn batch(life: &Story<'_>, ids: [B32; 2]) -> Order {
    let rows = ids.map(|id| S(vec![b(id), N(0)]));
    let body = S(vec![L(rows.into()), B(vec![])]);
    sign(&life.chain, life.next(), 2, st::CLAIM, body, 0)
}

pub(super) fn run(life: &mut Story<'_>, cut: u64, file: &File, day: &Challenge) {
    day.check_seed(life);
    let stores = copies(life, file);
    let owner = wallet_balance(life, 1);
    let [small, large] = [(stores[0], 1), (stores[1], RATE)].map(|(store, rate)| {
        let offer = terms(life.cur(), store, rate);
        let tx = submit(life, 1, st::OPEN, offer, 0, (10 * rate, 0));
        let id = object_id(&tx, 0, keys::family::STANDING_PAY);
        let proof = day.proof(store, file, 1);
        let take = S(vec![b(id), N(1), N(0), z(), N(0), z(), B(proof), B(vec![])]);
        submit(life, 2, st::JOIN, take, 0, (0, 0));
        seat(life, store, id, true);
        id
    });
    life.before(cut + 9 * SLOTS);
    let next = Challenge::midnight(life);
    for store in stores {
        prove(life, next.proof(store, file, 3), 0);
    }
    next.check_seed(life);
    life.before(cut + 10 * SLOTS);
    no_credit(life, small, 2);
    life.reject_signed(batch(life, [large, large]), codes::FIELD_RULE);
    assert_eq!((held(life, small), held(life, large)), (10, 10 * RATE));
    let mut both = [small, large];
    both.sort_unstable();
    let order = batch(life, both);
    assert!(collect(life, order, RATE + 1) > 1);
    life.reject_signed(batch(life, both), codes::FEE_UNCOVERED);
    assert_eq!((held(life, small), held(life, large)), (9, 9 * RATE));
    assert_eq!(wallet_balance(life, 1) + 10 * (RATE + 1), owner);
}
