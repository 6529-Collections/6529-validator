//! A malformed body should leave the signed nonce, cash and roots untouched.
use super::*;
use chain_tx::codes::Reject;

#[test]
fn reject_inconsistent_sizes_scopes_and_deadlines_before_charging() {
    let mut x = draft();
    let S(mut declaration) = declare(0, 0) else { unreachable!() };
    declaration[5] = N(u128::from(u64::MAX));
    let L(scopes) = &mut declaration[10] else { unreachable!() };
    let S(window) = &mut scopes[2] else { unreachable!() };
    window[9] = N(u128::from(u64::MAX));
    let S(mut move_to) = recover(pooled(3), 4) else { unreachable!() };
    move_to[3] = L(vec![S(vec![N(2), N(1)])]);
    for (code, body, why, field, index) in [
        (0x1840, S(declaration), 0x010d, 11, 3),
        (0x1841, S(vec![b(W), N(1), N(1), N(1), N(0), empty()]), 0x010d, 3, 0),
        (0x1842, stop(100, vec![numbered(1), numbered(1)]), 0x010d, 4, 2),
        (0x1843, lift(vec![], 1), 0x010d, 3, 0),
        (0x1844, S(move_to), 0x010d, 4, 0),
        (0x1845, take(0, 0, vec![]), 0x010d, 5, 0),
        (0x1846, S(vec![b(W), b(REASON), N(100), N(1), L(vec![N(1), N(1)]), empty()]), 0x010d, 5, 2),
        (0x1847, S(vec![b(W), b(REASON), N(1), N(1), b(person(4)), N(0), empty()]), 0x0109, 6, 0),
        (0x1848, S(vec![b(W), N(0), N(1), N(1), b(REASON), z(), empty()]), 0x010d, 3, 0),
        (0x1849, revoke(vec![numbered(1)], vec![N(2), N(3)]), 0x010d, 4, 0),
        (0x184a, stop(0, vec![numbered(1)]), 0x0109, 3, 0),
        (0x184b, clear(2), 0x0109, 5, 0),
    ] {
        x.uncharged(1, person(1), (code, 1), body, Reject::field(why, field, index));
    }
    x.pay(1, 0x1840, declare(0, 0));
}
