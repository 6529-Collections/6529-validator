//! The same listed voter can stop the payment before closing time.
//! A late vote pays a fee but cannot add or replace a mark.
use super::*;
use chain_tx::{codes, hash::hex};

#[test]
fn late_veto_leaves_zero_turnout() {
    close(false);
}

#[test]
fn late_reversal_keeps_the_veto() {
    close(true);
}

// Check the exact debit and nonce on the receiving node before and
// after opening its files again. A replay is refused before charging.
fn debit(c: &mut Chain, bytes: Vec<u8>, version: u16, code: u16) -> B32 {
    let tx = admit(&bytes, c.next_rules()).unwrap();
    let h = &tx.tx.header;
    let payer = if version == 1 { VOTER } else { COUNTER };
    assert_eq!((h.rule_version, tx.tx.op_type, tx.tx.op_version), (20, 0x1113, version));
    assert_eq!((h.principal, h.key_id), (payer, wallet(payer[0]).key_id()));
    let before = funds(c, payer);
    let out = receipt(c, bytes.clone(), code);
    let after = before - out.fee_paid;
    let check = |c: &Chain| {
        assert_eq!(funds(c, payer), after);
        assert_eq!(nonce::expected(c.state(), &payer, &h.key_id, 0).unwrap(), h.nonce + 1);
    };
    check(c);
    c.cold();
    c.refuse(&bytes, codes::NONCE);
    check(c);
    println!(
        "BALLOT_DEBIT|{}|{version}|{code:04X}|{}|{}|{before}|{after}|{}|{}|{}",
        hex(&out.tx_id),
        hex(&payer),
        h.nonce,
        out.fee_paid,
        out.ru_used,
        hex(&c.root())
    );
    out.tx_id
}

fn count_once(c: &mut Chain, q: &Ballot, timely: bool) -> Next {
    let start = progress(c, q);
    assert_eq!((start.vote, start.index, start.finished), (q.id(), 0, false));
    assert_eq!(q.observed(c.state()), 0);
    assert_ne!(start.cut, ZERO32);
    let skipped = Next { index: 1, ..start };
    let early = debit(c, count(c, skipped, false), 2, codes::STALE_VERSION);
    assert_eq!(progress(c, q), start);
    assert_eq!(q.observed(c.state()), 0);
    assert_eq!(booked(c, q), q.funds);

    let accepted = debit(c, count(c, start, false), 2, codes::OK);
    let end = progress(c, q);
    assert_eq!((end.vote, end.cut, end.index, end.finished), (q.id(), start.cut, 1, true));
    assert_ne!(end.prior, start.prior);
    assert_eq!(booked(c, q), 0);
    let weights = q.weights(c.state());
    assert_eq!(weights, (37, 0, if timely { 37 } else { 0 }));
    assert_eq!(q.observed(c.state()), u64::from(timely));
    assert_eq!(q.won(c.state()), !timely);

    // A new nonce admits the old page for execution. The completed
    // count keeps its result and never releases the deposit twice.
    let repeat = debit(c, count(c, start, false), 2, codes::STALE_VERSION);
    assert_ne!(repeat, accepted);
    assert_eq!(progress(c, q), end);
    assert_eq!(booked(c, q), 0);
    assert_eq!(q.weights(c.state()), weights);
    assert_eq!(q.observed(c.state()), u64::from(timely));
    assert_eq!(q.won(c.state()), !timely);
    println!(
        "BALLOT_PAGES|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        hex(&q.id()),
        hex(&start.cut),
        hex(&early),
        hex(&accepted),
        hex(&repeat),
        q.observed(c.state()),
        weights.0,
        weights.1,
        weights.2
    );
    end
}

fn close(timely: bool) {
    let mut e = Election::new(wo::group::LIST_ONLY);
    let (open, q) = e.attempt(None, false);
    let c = &mut e.route.chain;
    assert!(draft::imports::profile(c.next_rules()));
    let original = balances(c);
    let poster = funds(c, POSTER);
    let fee = charged(c, open, codes::OK);
    assert_eq!(booked(c, &q), q.funds);
    assert!(c.next_ms() < q.closes());
    if timely {
        debit(c, cast(c, &q, 2), 1, codes::OK);
    } else {
        c.advance(c.next_slot());
    }
    assert_eq!(c.next_ms(), q.closes());
    let choice = if timely { 1 } else { 2 };
    let late = debit(c, cast(c, &q, choice), 1, 0x3120);
    assert_eq!(c.at_height(c.height()), q.closes());
    assert_eq!(funds(c, POSTER), poster - fee - q.funds);
    assert_eq!(booked(c, &q), q.funds);
    let end = count_once(c, &q, timely);
    assert_eq!(funds(c, POSTER), poster - fee);
    assert_eq!(balances(c), original);
    println!("BALLOT_CLOSED|{}|{}|{choice}|{}|{timely}", hex(&q.id()), q.closes(), hex(&late));

    let (pay, _) = e.attempt(Some((&q, end.cut)), false);
    let c = &mut e.route.chain;
    if timely {
        c.refuse(&pay, codes::FIELD_RULE);
        assert_eq!(balances(c), original);
    } else {
        let paid = receipt(c, pay, codes::OK);
        let (available, from, to) = original;
        let delivered = (available - paid.fee_paid, from - ONE, to + ONE);
        assert_eq!(balances(c), delivered);
        c.finalize_ballot(&wallet(RECIPIENT[0]).key_id(), paid);
        assert_eq!(balances(c), delivered);
    }
}
