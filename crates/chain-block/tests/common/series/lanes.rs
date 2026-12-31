//! Change one lane before activation. A fresh signed transaction cannot
//! move it back or charge the same skip twice on the next calendar.
use super::*;
use chain_tx::{codes, ops::NonceSkip};

pub(crate) const CASE: Case = Case {
    name: "LANES",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 1],
    durable: &[2],
    blocks: 232,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    let read = |c: &Chain, lane| nonce::expected(&c.state, &person(1), &addr(1), lane).unwrap();
    life.before(cut - 1);
    let original = (read(&life.chain, 0), read(&life.chain, 2));
    for (index, (next, expected)) in
        [(5, 0), (5, codes::SKIP_RANGE), (8, 0), (7, codes::SKIP_RANGE)].into_iter().enumerate()
    {
        let op = Op::NonceSkip(NonceSkip { key_id: addr(1), lane: 3, new_next: next });
        let signed =
            transaction(&life.chain, life.next(), 1, person(1), (op.code(), op.version()), op.to_value(), expected);
        paid(life, signed);
        assert_eq!(read(&life.chain, 3), if index < 2 { 5 } else { 8 });
        assert_eq!((read(&life.chain, 0), read(&life.chain, 2)), (original.0 + index as u64 + 1, original.1));
    }
}
