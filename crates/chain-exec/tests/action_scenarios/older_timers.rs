//! Older items can survive their subject, a rules change or both.
//! These queue-level cases do not assert a new signed origin.
use super::*;
use chain_exec::{
    bindings::held,
    handlers::{escrow, market},
    outbox,
};

#[test]
fn dated_receipt_work_starts_at_the_trial_boundary() {
    let clock = actions::calendar(&Rules::v1(actions::NET));
    let start = clock.entries().last().unwrap().activation_slot;
    let due_time = clock.slot_start_ms(start).unwrap();
    let notice = Item { kind: 0x0f86, due_time, object_ref: [7; 32], data: vec![] };
    for (slot, expected) in [(start - 1, 44_300), (start, 47_500)] {
        let p = Params::lone(clock.rules_at(slot).unwrap().clone());
        assert_eq!(items::ItemCosts::of(&p).cost(&notice), expected);
    }
}

#[test]
fn notices_of_retired_objects_drain_without_recreating_the_objects() {
    let (p, _, now) = plan();
    let due = now - 60_000;
    let owner = [9; 32];
    let key = [5; 32];
    let id = [7; 32];
    let item = |kind, object_ref, data| Item { kind, due_time: due, object_ref, data };
    let cases = [
        (item(0x0f31, id, vec![]), 79_000),
        (item(0x0f32, [0; 32], b"lapsed".to_vec()), 12_400),
        (item(0x0f33, id, [owner, key].concat()), 75_300),
        (item(0x0f37, id, due.to_be_bytes().to_vec()), 14_800),
        (item(0x0f38, id, vec![]), 327_050),
        (item(0x0f3a, id, p.currency_asset.to_vec()), 80_000),
        (item(0x0f3a, id, vec![]), 80_000),
        (item(0x0f3c, id, vec![]), 35_700),
        (item(0x0f3e, id, vec![16]), 241_700),
        (held::keep_due_item(&owner, due), 165_000),
        (escrow::end_item(&id, due, 1), 23_500),
        (escrow::end_item(&id, due, 2), 323_200),
        (item(0x0f43, id, vec![]), 5_000),
        (item(0x0f48, id, vec![]), 5_000),
        (item(0x0f49, id, vec![16]), 53_000),
        (outbox::check_item(3, due, 1), 20_500),
        (outbox::end_item(3, due), 28_900),
        (item(0x0f78, outbox::end_item(3, due).object_ref, vec![0]), 5_000),
        (item(0x0f86, id, vec![]), 47_500),
        (market::order_end_item(&id, due), 20_300),
    ];
    let costs = items::ItemCosts::of(&p);
    for (it, expected) in cases {
        let kind = it.kind;
        let cost = costs.cost(&it);
        let q = if kind == 0x0f87 { MARKET } else { EXPIRY };
        let mut state = State::new();
        let empty = state.roots();
        assert_eq!(cost, expected, "{kind:04X}");
        let charged = once(&mut state, q, it, 0, "retired");
        assert_eq!(charged, cost, "{kind:04X}");
        assert_eq!(state.roots(), empty, "{kind:04X}");
    }
}
