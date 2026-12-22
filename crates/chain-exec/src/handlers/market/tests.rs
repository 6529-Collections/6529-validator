//! The clearing step's parts alone: the auction, the falling price and the
//! resale right. The handlers and whole blocks run against the reference's
//! worlds in `vectors`.

use super::*;

mod released_orders;

fn d(i: u8) -> B32 {
    [i; 32]
}

#[test]
fn the_auction_alone() {
    // One unit asked at 50; bids 100, 90, 60: the 100 takes it at 90.
    let c = auction(&[(100, 1, d(1)), (90, 1, d(2)), (60, 1, d(3))], &[(50, 1, d(9))]);
    assert_eq!((c.price, c.taken.clone(), c.returned.clone()), (90, vec![(0, 1)], vec![1, 2]));
    assert_eq!(c.pairs, vec![(0, 0, 1)]);
    // No second bid: the ask.
    assert_eq!(auction(&[(100, 1, d(1))], &[(50, 1, d(9))]).price, 50);
    // A tie: the lower draw first, paying its own bid.
    let c = auction(&[(100, 1, d(5)), (100, 1, d(4))], &[(50, 1, d(9))]);
    assert_eq!((c.price, c.taken), (100, vec![(1, 1)]));
    // A pooled book of two asks: the text's walk.
    let c = auction(&[(120, 2, d(1)), (100, 2, d(2)), (90, 1, d(3))], &[(80, 3, d(8)), (95, 2, d(9))]);
    assert_eq!((c.price, c.taken.clone(), c.returned.clone()), (95, vec![(0, 2), (1, 2)], vec![2]));
    assert_eq!(c.pairs, vec![(0, 0, 2), (1, 0, 1), (1, 1, 1)]);
    // A bid's units are a most: the 2 at 95 gets the 1 left after the 3
    // at 120, the 1 at 90 gets none and prices them.
    let c = auction(&[(120, 3, d(1)), (95, 2, d(2)), (90, 1, d(3))], &[(50, 4, d(9))]);
    assert_eq!((c.price, c.taken.clone(), c.returned.clone()), (90, vec![(0, 3), (1, 1)], vec![2]));
    // A large bid can't price the bids beside it: 10 at 119 under 1 at 120
    // takes the 9 left, and the 105, the first bid that gets none, prices
    // all ten.
    let c = auction(&[(120, 1, d(1)), (119, 10, d(2)), (105, 1, d(3)), (101, 1, d(4))], &[(100, 10, d(9))]);
    assert_eq!((c.price, c.taken.clone(), c.returned.clone()), (105, vec![(0, 1), (1, 9)], vec![2, 3]));
    assert_eq!(c.pairs, vec![(0, 0, 1), (1, 0, 9)]);
    // Every taken bid is at least the price, every delivering ask at most.
    for (bids, asks) in [
        (vec![(7, 3, d(1)), (7, 3, d(2)), (6, 1, d(3))], vec![(5, 4, d(7)), (6, 4, d(8))]),
        (vec![(1, 1, d(1))], vec![(2, 1, d(9))]),
    ] {
        let c = auction(&bids, &asks);
        for &(i, n) in &c.taken {
            assert!(bids[i].0 >= c.price && n <= bids[i].1);
        }
        for &(_, k, _) in &c.pairs {
            assert!(asks[k].0 <= c.price);
        }
        let sold: u64 = c.pairs.iter().map(|p| p.2).sum();
        let bought: u64 = c.taken.iter().map(|&(_, n)| n).sum();
        assert_eq!(sold, bought);
    }
    // A bid above no ask's price is never taken.
    assert!(auction(&[(1, 1, d(1))], &[(2, 1, d(9))]).taken.is_empty());
}

#[test]
fn the_price_falls_in_a_line_toward_the_seller() {
    let o = Order { unit_price: 300, end_unit_price: 100, start_ms: 0, expires_ms: 10, ..Order::default() };
    assert_eq!(price_at(&o, 0).unwrap(), 300);
    assert_eq!(price_at(&o, 5).unwrap(), 200);
    assert_eq!(price_at(&o, 3).unwrap(), 240);
    assert_eq!(price_at(&Order { end_unit_price: 299, ..o.clone() }, 1).unwrap(), 300);
    assert_eq!(price_at(&Order { unit_price: 7, end_unit_price: 7, ..o }, 9).unwrap(), 7);
}

#[test]
fn the_right_by_base() {
    let terms = |base, rate, price_rate| NftClass {
        resale: Resale { base, rate_bps: rate, price_rate_bps: price_rate, ..Resale::default() },
        ..NftClass::default()
    };
    // PRICE 5% on 2 units at 100.
    assert_eq!(right(&terms(no::resale_base::PRICE, 500, 0), 0, 2, 100, 0).unwrap(), 10);
    // GAIN 10% over a basis of 30, and 1% on the price.
    assert_eq!(right(&terms(no::resale_base::GAIN, 1_000, 100), 0, 6, 100, 30).unwrap(), 42 + 6);
    // No gain below the basis.
    assert_eq!(right(&terms(no::resale_base::GAIN, 1_000, 0), 0, 1, 20, 30).unwrap(), 0);
    // A minimum and a maximum, per unit.
    let mut c = terms(no::resale_base::PRICE, 500, 0);
    c.resale.min_per_sale = 7;
    assert_eq!(right(&c, 0, 2, 100, 0).unwrap(), 14);
    c.resale.min_per_sale = 0;
    c.resale.max_per_sale = 3;
    assert_eq!(right(&c, 0, 2, 100, 0).unwrap(), 6);
    // The term's end, and NONE.
    c.resale.term_end_ms = 5;
    assert_eq!(right(&c, 5, 2, 100, 0).unwrap(), 0);
    assert_eq!(right(&terms(no::resale_base::NONE, 0, 0), 0, 2, 100, 0).unwrap(), 0);
}

/// The market's held money moves through `held_money`: the hold, a pair's
/// credits from the fill's escrow (a split's share and the seller) and the
/// money back leave the records the direct moves before them left,
/// Balances and ADDRESS numbers alike, for a buyer with its ADDRESS number,
/// as every funded address has one from its first credit. A buyer with
/// none, which no chain holds, gets its number with the money back, as any
/// held payout gives one; the balances stay the same.
#[test]
fn held_money_leaves_the_direct_moves_records() {
    use chain_state::state::StateScan;
    use chain_state::{Overlay, State};
    use chain_tx::hash::address_word;
    const ONE: u128 = 1_000_000_000_000_000_000;
    let (buyer, seller, payee) = ([0xb1; 20], [0x5e; 20], [0x5a; 20]);
    let (bw, cur, item, tx) = (address_word(&buyer), ids::asset_fake6529(), d(4), d(7));
    let fid = fill_id(&tx);
    let fill = Fill { order_id: d(3), quantity: 2, limit: 6 * ONE, tx_id: tx };
    let (paid, part, h) = (4 * ONE, ONE, 9);
    let rules = chain_tx::rules::Rules::market_preview([0; 32]);
    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: address_word(&payee), bps: 10_000 };
    let all = |o: &Overlay<'_, State>, prefix: &[u8]| o.range(prefix, None, usize::MAX).unwrap();
    let balances = keys::family::BALANCE.to_be_bytes();
    for numbered in [true, false] {
        let mut base = State::new();
        if numbered {
            money::credit_unbound(&mut base, &buyer, &cur, 10 * ONE, 1).unwrap();
        } else {
            money::credit(&mut base, HolderKind::Address, &bw, &cur, 10 * ONE).unwrap();
        }
        typed::put(&mut base, &keys::fill(&item, &bw), &fill).unwrap();
        // The direct moves, as the market made them before.
        let mut a = Overlay::new(&base);
        money::debit(&mut a, HolderKind::Address, &bw, &cur, fill.limit).unwrap();
        money::credit(&mut a, HolderKind::Escrow, &fid, &cur, fill.limit).unwrap();
        money::debit(&mut a, HolderKind::Escrow, &fid, &cur, paid).unwrap();
        money::credit_unbound(&mut a, &payee, &cur, part, h).unwrap();
        money::credit_unbound(&mut a, &seller, &cur, paid - part, h).unwrap();
        money::debit(&mut a, HolderKind::Escrow, &fid, &cur, fill.limit - paid).unwrap();
        money::credit(&mut a, HolderKind::Address, &bw, &cur, fill.limit - paid).unwrap();
        records::remove(&mut a, &keys::fill(&item, &bw)).unwrap();
        // The market's own: the hold, the share, the seller, the money back.
        let mut b = Overlay::new(&base);
        held_money::hold(&mut b, &rules, &buyer, &fid, &cur, fill.limit).unwrap();
        pay_shares(&mut b, &fid, &cur, &[&share], part, 10_000, h).unwrap();
        held_money::pay_out(&mut b, &fid, &cur, &seller, paid - part, h).unwrap();
        finish(&mut b, &cur, &bw, &fill, fill.limit - paid, &item, h).unwrap();
        assert_eq!(held_money::held(&b, &fid, &cur), Ok(0), "the escrow ends empty, its record gone");
        assert_eq!(all(&b, &balances), all(&a, &balances), "numbered {numbered}: the same balances");
        let number = |o: &Overlay<'_, State>| crate::numbers::number_of(o, crate::numbers::kind::ADDRESS, &ZERO32, &bw);
        if numbered {
            assert_eq!(all(&b, &[]), all(&a, &[]), "every record, byte for byte");
        } else {
            assert_eq!((number(&a).unwrap(), number(&b).unwrap().is_some()), (None, true));
        }
    }
}

mod accessory_custody;
