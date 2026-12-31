//! R17 and R24. The clock ends an order. No STOP_CLEAR is needed.
use super::super::court::{declare, stop};
use super::*;
use chain_tx::ops::Op;

const HINTS: u16 = (1 << 5) | (1 << 6);
pub(super) fn signed_title(x: &mut Run, binding: u8, freeze: bool) -> B32 {
    let S(mut f) = nft_builders::work(addr(1)).to_value() else { unreachable!() };
    f[7] = N(no::mutability::FROZEN.into());
    let mut powers = vec![1, 2];
    if freeze {
        powers.push(10);
    }
    f[11] = L(powers.into_iter().map(|k| S(vec![N(k), N(2), N(0), N(0)])).collect());
    let court = wire::PartyIn { kind: 1, reference: person(2), ..Default::default() };
    f.extend([N(8), N(0x3fff), L(vec![S(court.to_fields())])]);
    let create = x.request(1, person(1), (0x1407, 2), S(f), 0);
    let w = ids::object_id(&create, 0, ids::kind::WORK);
    let mut terms = super::super::classes::extended(nft_builders::terms(w, false, false));
    terms[10] = N(binding.into());
    x.request(1, person(1), (0x1411, 3), S(terms), 0);
    let S(mut reach) = declare(0, 0) else { unreachable!() };
    reach[0] = b(w);
    let L(scopes) = &mut reach[10] else { unreachable!() };
    scopes.retain(|v| freeze && v.as_struct().unwrap()[0] == N(10));
    x.pay(1, 0x1840, S(reach));
    accept(x, w);
    let S(mut issue) = nft_builders::mint(w, 1, addr(3), 3).to_value() else { unreachable!() };
    issue.push(wire::empty());
    let tx = x.request(1, person(1), (0x1408, 2), S(issue), 0);
    if binding == no::binding::IDENTITY {
        for n in 1..=3 {
            x.request(3, ZERO32, (0x1413, 1), S(vec![b(ids::receipt_id(&tx, n)), N(0)]), 0);
        }
    }
    w
}

pub(super) fn order(w: B32, ms: u128, n: u128) -> Value {
    let targets = (1..=n).map(|i| S(vec![N(1), N(i), b(person(3)), N(1)])).collect();
    let S(mut f) = stop(ms, targets) else { unreachable!() };
    f[0] = b(w);
    S(f)
}

fn send(w: B32, serial: u64) -> Value {
    Op::NftTransfer(no::NftTransfer {
        work_id: w,
        class_index: 1,
        serial,
        quantity: 1,
        recipient_kind: no::recipient::ADDRESS,
        recipient: addr(4),
        as_receipt: no::as_receipt::LAND,
        fee: 0,
    })
    .to_value()
}

fn burn(w: B32, serial: u64) -> Value {
    Op::NftBurn(no::NftBurn { work_id: w, class_index: 1, serial, quantity: 1 }).to_value()
}

#[test]
fn an_expired_stop_and_freeze_cannot_block_a_transfer_or_burn() {
    let mut x = Run::new();
    let w = signed_title(&mut x, no::binding::FREE, true);
    x.pay(2, 0x1842, order(w, 2_000, 2));
    x.pay(1, 0x184a, order(w, 3_000, 2));
    let before = [x.unit(w, 1), x.unit(w, 2)];
    for u in &before {
        assert_eq!(u.flags & HINTS, HINTS);
    }
    for elapsed in [0, 2_000, 2_999] {
        x.now = T + elapsed;
        x.request(3, ZERO32, (0x1409, 1), send(w, 1), 0x3842);
        x.request(3, ZERO32, (0x140a, 1), burn(w, 2), 0x3842);
        assert_eq!([x.unit(w, 1), x.unit(w, 2)], before);
    }
    x.now = T + 3_000;
    x.request(3, ZERO32, (0x1409, 1), send(w, 1), 0);
    x.request(3, ZERO32, (0x140a, 1), burn(w, 2), 0);
    assert_eq!((x.unit(w, 1).holder, x.unit(w, 1).flags & HINTS), (addr(4), 0));
    assert_eq!((x.unit(w, 2).status, x.unit(w, 2).flags), (Unit::BURNED, 0));
}

#[test]
fn the_bound_holder_may_burn_while_both_orders_are_live() {
    use chain_exec::handlers::beyond::court::records as rr;
    let mut x = Run::new();
    let w = signed_title(&mut x, no::binding::IDENTITY, true);
    let until = N((T + DAY).into());
    let lock = S(vec![b(w), N(1), N(2), N(1), N(0), z(), until.clone(), N(0), z()]);
    let grant = S(vec![b(w), N(1), N(3), N(1), N(2), N(0), N(1), b(person(4)), until, N(3), N(0)]);
    let first = x.request(3, person(3), (rights::LOCK, 1), lock, 0);
    let hold = keys::unit_hold(&ids::object_id(&first, 0, keys::family::UNIT_HOLD));
    x.request(3, person(3), (rights::GRANT, 1), grant, 0);
    let book = keys::unit_rights(&w, 1, 3);
    assert!(records::exists(&x.s, &hold).unwrap());
    assert!(records::exists(&x.s, &book).unwrap());
    x.pay(2, 0x1842, order(w, 2_000, 3));
    x.pay(1, 0x184a, order(w, 3_000, 3));
    x.request(3, ZERO32, (0x1409, 1), send(w, 1), 0x3418);
    for serial in 1..=3 {
        let k = rr::subject_key(rr::UNIT_STOP, &w, 1, serial);
        let before = rr::Stop::load(&x.s, &k).unwrap().unwrap();
        assert_eq!(x.unit(w, serial).flags & HINTS, HINTS);
        x.request(3, ZERO32, (0x140a, 1), burn(w, serial), 0);
        let u = x.unit(w, serial);
        assert_eq!((u.status, u.flags, u.lock_ref), (Unit::BURNED, 0, ZERO32));
        assert_eq!(rr::Stop::load(&x.s, &k).unwrap(), Some(before));
    }
    assert!(!records::exists(&x.s, &hold).unwrap());
    assert!(!records::exists(&x.s, &book).unwrap());
}

#[test]
fn export_waits_for_the_last_stop_power_to_lapse_and_clears_its_hint() {
    let mut x = Run::new();
    super::bridge_lines(&mut x);
    let w = signed_title(&mut x, no::binding::FREE, false);
    x.request(1, person(1), (bridge::OPEN, 1), S(vec![N(1)]), 0);
    x.pay(2, 0x1842, order(w, 2_000, 1));
    // Relinquish STOP, the sole reach over this work. The earlier
    // order expires before the narrowing takes effect seven days later.
    x.pay(2, 0x1841, S(vec![b(w), N(1), N(0), N(1), N(0), wire::empty()]));
    let item = || S(vec![N(1), b(w), N(1), N(1), N(1), b(addr(3))]);
    x.now = T + 7 * DAY - 1;
    x.request(3, person(3), (bridge::EXPORT, 1), item(), 0x3843);
    assert_ne!(x.unit(w, 1).flags & HINTS, 0);
    x.now += 1;
    x.request(3, person(3), (bridge::EXPORT, 1), item(), 0);
    let u = x.unit(w, 1);
    assert_eq!((u.status, u.flags & HINTS), (4, 0));
    assert_eq!(x.holding(w, 3).quantity, 2);
}
