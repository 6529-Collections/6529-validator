//! Reserve two fills against one spending limit, then clear the one the buyer can pay for.
use super::*;
use chain_exec::{handlers::market, typed::MakerOrders};
use chain_state::{state::StateWrite, Overlay};
use chain_tx::{
    market_ops::{side, OrderCreate, OrderFill},
    market_orders::{BATCH_FILL, CANCEL_ALL},
};

fn royalty(rate_bps: u16) -> ResaleTerms {
    ResaleTerms { base: resale_base::PRICE, rate_bps, ..Default::default() }
}

fn listing(x: &Run, id: B32, serial: u64) -> Op {
    let binding = market::work_bind(&id, &work(x, id));
    Op::OrderCreate(Box::new(OrderCreate {
        side: side::SELL,
        work_id: id,
        class_index: 1,
        serial,
        quantity: 1,
        unit_price: 100,
        end_unit_price: 100,
        pay_asset: x.cur(),
        expires_ms: x.now + DAY,
        bind: market::unit_bind(&binding, 1, serial, &x.unit(id, serial)),
        ..Default::default()
    }))
}

fn batch(mode: u128, orders: &[B32]) -> Value {
    let fills = orders
        .iter()
        .map(|&order_ref| S(OrderFill { order_ref, quantity: 1, limit: 100, ..Default::default() }.to_fields()))
        .collect();
    S(vec![N(mode), L(fills), N(100)])
}

// The signed fill only reserves money. Clearing and expiry run separately in the block.
fn replay_step<T: std::fmt::Debug + Eq>(state: &mut State, step: impl Fn(&mut dyn StateWrite) -> T) -> T {
    let reads = Recorder::new(state);
    let mut overlay = Overlay::new(&reads);
    let result = step(&mut overlay);
    let changes = overlay.into_diff();
    let mut keys = reads.keys();
    keys.extend(changes.keys().cloned());
    let (app, registration) = state.roots();
    let mut witness = State::decode_witness(&state.witness(&keys).encode_witness(), &app, &registration).unwrap();
    assert_eq!(step(&mut witness), result);
    state.apply(&changes).unwrap();
    assert_eq!(witness.roots(), state.roots());
    result
}

#[test]
fn a_delayed_royalty_cut_applies_when_a_batch_clears_and_cancel_all_invalidates_the_remainder() {
    let mut x = Run::new();
    let id = create_work(&mut x, draft(mutability::FROZEN, &[power::ROYALTY]));
    let mut body = new_class(id, numbering::AT_MINT);
    let Op::ClassAdd(data) = &mut body else { unreachable!() };
    data.resale = royalty(1000);
    creator(&mut x, 1, body, 0);
    creator(&mut x, 1, accept_work(id, 1), 0);
    creator(&mut x, 1, builders::mint(id, 1, addr(2), 2), 0);
    let change = |rate| S(vec![b(id), N(1), S(royalty(rate).to_fields())]);
    x.attempt(1, 0x1427, change(1100), codes::RESALE_NOT_LOWER);
    assert_eq!(class(&x, id).next_resale_ms, 0);
    x.pay(1, 0x1427, change(500));
    let effective = T + 7 * DAY;
    let c = class(&x, id);
    assert_eq!(c.next_resale_ms, effective);
    assert_eq!(market::right(&c, effective - 1, 1, 100, 0).unwrap(), 10);
    assert_eq!(market::right(&c, effective, 1, 100, 0).unwrap(), 5);
    x.now = effective;
    let seller = |x: &Run| typed::get::<MakerOrders, _>(&x.s, &keys::maker_orders(&addr(2))).unwrap();
    let first = listing(&x, id, 1);
    let bad = owner(&mut x, 1, first.clone(), codes::UNIT_STATE);
    let rejected = ids::object_id(&bad, 0, keys::family::ORDER);
    assert!(!records::exists(&x.s, &keys::order(&rejected)).unwrap());
    assert_eq!(x.unit(id, 1).lock_ref, ZERO32);
    let first = ids::object_id(&owner(&mut x, 2, first, 0), 0, keys::family::ORDER);
    let second = listing(&x, id, 2);
    let second = ids::object_id(&owner(&mut x, 2, second, 0), 0, keys::family::ORDER);
    assert_eq!((x.unit(id, 1).lock_ref, x.unit(id, 2).lock_ref), (first, second));
    assert_eq!(seller(&x).open, 2);

    // The strict batch rolls back its first reservation when the second exceeds the total.
    x.request(3, person(3), (BATCH_FILL, 1), batch(1, &[first, second]), codes::FILL_LIMIT);
    assert!(!records::exists(&x.s, &keys::fill_list()).unwrap());
    assert_eq!(x.cash(3), BAL);
    let tx = x.request(3, person(3), (BATCH_FILL, 1), batch(2, &[first, second]), 0);
    let child = ids::object_id(&tx, 0, BATCH_FILL);
    let escrow = |x: &Run| held_money::held(&x.s, &market::fill_id(&child), &x.cur()).unwrap();
    assert_eq!((x.cash(3), escrow(&x)), (BAL - 100, 100));
    let block = Block { height: x.height - 1, time_ms: x.now };
    let sold = replay_step(&mut x.s, |s| market::clear(s, &x.p, &block, &[55; 32]).unwrap());
    assert_eq!(sold.len(), 1);
    assert_eq!((sold[0].tx_id, sold[0].units, sold[0].price, sold[0].back), (child, 1, 100, 0));
    assert_eq!(sold[0].from, vec![(first, addr(2), 1)]);
    assert_eq!((x.cash(1), x.cash(2), x.cash(3), escrow(&x)), (BAL + 5, BAL + 95, BAL - 100, 0));
    assert_eq!((x.unit(id, 1).holder, x.unit(id, 2).holder), (addr(3), addr(2)));
    assert_eq!((seller(&x).counter, seller(&x).open), (0, 1));
    assert!(replay_step(&mut x.s, |s| market::clear(s, &x.p, &block, &[55; 32]).unwrap()).is_empty());

    // Cancellation stops new sales. Expiry releases the unsold unit.
    let cancel = || S(vec![b(addr(2)), N(0)]);
    x.request(3, person(3), (CANCEL_ALL, 1), cancel(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(seller(&x).counter, 0);
    x.request(2, person(2), (CANCEL_ALL, 1), cancel(), 0);
    x.request(2, person(2), (CANCEL_ALL, 1), cancel(), codes::STALE_VERSION);
    assert_eq!((seller(&x).counter, seller(&x).open), (1, 1));
    x.request(3, person(3), (BATCH_FILL, 1), batch(1, &[second]), codes::ORDER_DEAD);
    assert_eq!(x.cash(3), BAL - 100);
    assert_eq!(x.unit(id, 2).lock_ref, second);
    let expiry = x.now + DAY;
    let expire = |x: &mut Run, time_ms| {
        let env = Env {
            params: &x.p,
            block: Block { height: x.height, time_ms },
            tdh: &x.lists,
            entry_ordinal: &EntryOrdinal::new(),
        };
        x.height += 1;
        replay_step(&mut x.s, |s| chain_exec::items::run_market_queue(s, &env, 64, 50_000_000).unwrap())
    };
    assert!(expire(&mut x, expiry - 1).ran.is_empty());
    let result = expire(&mut x, expiry + DAY);
    assert_eq!(result.ran.len(), 2);
    assert_eq!(result.work, 2 * chain_tx::work::market::ORDER_END_RUN);
    assert_eq!((x.unit(id, 2).lock_ref, seller(&x).open), (ZERO32, 0));
    assert!(expire(&mut x, expiry + DAY).ran.is_empty());
    assert_eq!((x.cash(1), x.cash(2), x.cash(3)), (BAL + 5, BAL + 95, BAL - 100));
}
