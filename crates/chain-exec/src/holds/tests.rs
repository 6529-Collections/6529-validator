//! The section's record-level rules (P61, "Delayed large payments: rule
//! version 17"): live holds by the stamp, HOLD_END's effect, and
//! PendingStarters by key address. The scenarios through step 9 and the
//! handlers, and the vectors' replay, are in the crate's tests.

use super::*;
use chain_state::State;

const W: [u8; 20] = [0xa1; 20];
const T0: u64 = 1_796_860_800_000;

fn hold(i: u8, due_ms: u64, end_ms: u64) -> HeldPayment {
    HeldPayment { hold_id: [i; 32], amount: 5, due_ms, end_ms }
}

#[test]
fn live_holds_follow_the_stamp_and_their_end() {
    let stamp = [7; 32];
    let rec = HeldPayments { stamp, holds: vec![hold(1, T0, T0 + 10), hold(2, T0, T0 + 20)] };
    assert_eq!(live(Some(&rec), &stamp, T0), rec.holds);
    assert_eq!(live(Some(&rec), &stamp, T0 + 10), vec![hold(2, T0, T0 + 20)], "the first has ended");
    assert!(live(Some(&rec), &[8; 32], T0).is_empty(), "another stamp: none live");
    assert!(live(None, &stamp, T0).is_empty());
    assert_eq!(record_of(stamp, vec![]), None, "no record holds an empty list");
}

#[test]
fn hold_end_removes_only_its_own_hold_at_or_after_its_end() {
    let mut s = State::new();
    let word = address_word(&W);
    let first = hold(1, T0, T0 + 100);
    let again = hold(1, T0 + 50, T0 + 200);
    typed::put(&mut s, &keys::held_payments(&word), &HeldPayments { stamp: [7; 32], holds: vec![again.clone()] })
        .unwrap();
    // The first hold's item finds the hold made again with a later end:
    // it leaves it alone.
    hold_end(&mut s, &hold_end_item(&W, &first.hold_id, first.end_ms), T0 + 100).unwrap();
    assert_eq!(held(&s, &W).unwrap().map(|r| r.holds), Some(vec![again.clone()]));
    // Its own item, before its end: nothing; at its end: gone, and the
    // record with it.
    hold_end(&mut s, &hold_end_item(&W, &again.hold_id, again.end_ms), T0 + 199).unwrap();
    assert!(held(&s, &W).unwrap().is_some());
    hold_end(&mut s, &hold_end_item(&W, &again.hold_id, again.end_ms), T0 + 200).unwrap();
    assert_eq!(held(&s, &W).unwrap(), None);
    // An item for a wallet with no record does nothing.
    hold_end(&mut s, &hold_end_item(&W, &again.hold_id, again.end_ms), T0 + 300).unwrap();
    let it = hold_end_item(&W, &[3; 32], 9);
    assert_eq!((it.kind, it.due_time, it.object_ref, it.data.len()), (h::HOLD_END, 9, word, 40));
}

#[test]
fn starters_are_written_by_key_address_in_member_order() {
    use chain_tx::shared::{PolicyMember, PolicyNode};
    let key = |b: u8| PolicyMember { kind: 1, id: address_word(&[b; 20]) };
    let m = |i: u8| PolicyNode::new(chain_tx::shared::node::MEMBER, vec![], vec![i]);
    let wp = WalletPolicy::from_rules(
        vec![key(1), key(2), key(3)],
        vec![(class::MONEY, vec![m(0)]), (class::POLICY, vec![m(0)])],
        100,
        7,
    );
    let ps = starters_written(&wp, 0b101, 42);
    assert_eq!(ps, PendingStarters { applies_at_ms: 42, starters: vec![[1; 20], [3; 20]] });
    let mut s = State::new();
    write_starters(&mut s, &W, &ps).unwrap();
    assert_eq!(typed::get::<PendingStarters, _>(&s, &keys::pending_starters(&address_word(&W))).unwrap(), ps);
    delete_starters(&mut s, &W).unwrap();
    assert_eq!(
        typed::get::<PendingStarters, _>(&s, &keys::pending_starters(&address_word(&W))).unwrap(),
        PendingStarters::default()
    );
    delete_starters(&mut s, &W).unwrap();
}
