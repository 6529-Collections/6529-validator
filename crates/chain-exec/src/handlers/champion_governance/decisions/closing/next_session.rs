//! Offline vote decision only. No authentication or operation.
use super::super::Payment;
use super::*;

const HOUR: u64 = 3_600_000;
const OPEN: u64 = 10 * HOUR;
const CLOSE: u64 = OPEN + DAY_MS;
const START: u64 = CLOSE + 300_000;
const END: u64 = CLOSE + 1_200_000;
const DEADLINE: u64 = CLOSE + 4 * HOUR;
const ORDER: [B32; 2] = [[99; 32], [11; 32]];

// Fresh permission cannot change the winning offer.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Offer {
    network: B32,
    champion: B32,
    revision: u32,
    policy: B32,
    ballot: B32,
    winner: B32,
    mode: u8,
    kind: u16,
    asset: B32,
    payment: Payment,
}

#[derive(Clone, Copy)]
struct Limits {
    per_act: u128,
    per_day: u128,
    total_out: u128,
    max_fee: u128,
    bytes: u32,
    work: u64,
}

#[derive(Clone, Copy)]
struct Opening {
    offer: Offer,
    original_session: B32,
    original_end: u64,
    result_expires: u64,
    payment_deadline: u64,
    envelope_expires: u64,
    limits: Limits,
}

// External session selection supplies these facts before any request.
#[derive(Clone, Copy)]
struct Next {
    id: B32,
    eligible_from: u64,
    end: u64,
}

struct Outcome {
    ballot: B32,
    close: u64,
    result: ResultAtClose,
}

#[derive(Clone, Copy)]
struct Current {
    offer: Offer,
    session: B32,
    issued: u64,
    expires: u64,
    grant_expires: u64,
    fresh_approvals: bool,
    allowed: bool,
    frozen: bool,
    unused: Option<bool>,
    payer: B32,
    limits: Limits,
    spent: u128,
    fees: u128,
    remaining: u128,
    address_funds: u128,
    fee_funds: u128,
    wire_bytes: u32,
    byte_price: u128,
    ru_price: u128,
    tip: u128,
    service_charge: u128,
}

#[derive(Debug, PartialEq, Eq)]
enum Status {
    Missing,
    NewVote,
    Refused,
    Expired,
    Frozen,
    // Execution still requires fresh authorization and atomic one-time use.
    NoRevote { approval_until: u64, reserve: u128 },
}

fn review(
    w: &Window<'_>,
    prior: Opening,
    outcome: Option<&Outcome>,
    next: Option<Next>,
    now: u64,
    fresh: Current,
) -> Status {
    let c = prior.offer;
    // For this proposed profile the fixed result deadline at opening is
    // the payment deadline. Never lengthen an earlier existing expiry.
    if prior.result_expires != prior.payment_deadline
        || prior.payment_deadline <= w.deadline()
        || prior.payment_deadline > prior.envelope_expires
        || prior.payment_deadline == u64::MAX
        || c.kind != 1
        || c.mode != w.mode
        || c.ballot != w.digest
        || !matches!(c.mode, APPROVE | VETO | WEIGHTED)
        || c.payment.mandate != 0
        || c.payment.amount == 0
        || c.revision == 0
        || [c.network, c.champion, c.policy, c.asset, c.payment.recipient, prior.original_session].contains(&ZERO32)
        || c.payment.recipient == c.champion
        || prior.original_end <= w.opens
        || prior.original_end > w.deadline()
    {
        return Refused;
    }
    if now >= prior.payment_deadline {
        return Expired;
    }
    if now < w.deadline() {
        return Missing;
    }
    let (Some(out), Some(session)) = (outcome, next) else { return Missing };
    if out.ballot != w.digest
        || out.close != w.deadline()
        || out.result.winner != Some(c.winner)
        || !(if w.mode == WEIGHTED { w.ranked.contains(&c.winner) } else { c.winner == w.digest })
    {
        return Refused;
    }
    if session.id == ZERO32
        || session.id == prior.original_session
        || session.eligible_from < out.close
        || session.end <= session.eligible_from
    {
        return Refused;
    }
    let approval_until = session.end.min(prior.payment_deadline);
    if now >= approval_until || session.eligible_from >= approval_until {
        return Expired;
    }
    match fresh.unused {
        None => return Missing,
        Some(false) => return Refused,
        Some(true) => {}
    }
    if fresh.offer != c {
        let requested = fresh.offer.payment;
        let amended = Offer { payment: requested, ..c };
        return if fresh.offer == amended && requested.mandate == 0 { NewVote } else { Refused };
    }
    if fresh.frozen {
        return Frozen;
    }
    if fresh.session != session.id
        || fresh.issued < session.eligible_from
        || fresh.issued > now
        || fresh.issued / DAY_MS != now / DAY_MS
        || fresh.expires <= now
        || fresh.grant_expires <= now
        || !fresh.fresh_approvals
        || !fresh.allowed
        || fresh.payer != c.champion
        || fresh.tip != 0
        || fresh.service_charge != 0
    {
        return Refused;
    }
    let old = prior.limits;
    let new = fresh.limits;
    if fresh.wire_bytes == 0
        || fresh.wire_bytes > new.bytes
        || new.bytes > old.bytes
        || new.work == 0
        || new.work > old.work
        || new.max_fee > old.max_fee
        || fresh.byte_price == 0
        || fresh.ru_price == 0
    {
        return Refused;
    }
    // Current exposure only. The original service stays paid.
    let reserve = fresh
        .byte_price
        .checked_mul(u128::from(fresh.wire_bytes))
        .and_then(|b| b.checked_add(fresh.ru_price.checked_mul(u128::from(new.work))?));
    let Some(reserve) = reserve else { return Refused };
    let amount = c.payment.amount;
    let Some(day) = fresh.spent.checked_add(amount) else { return Refused };
    let all = day.checked_add(fresh.fees).and_then(|v| v.checked_add(reserve));
    if amount > fresh.address_funds
        || reserve > fresh.fee_funds
        || reserve > new.max_fee
        || amount > old.per_act.min(new.per_act)
        || day > old.per_day.min(new.per_day)
        || all.is_none_or(|v| v > old.total_out.min(new.total_out))
        || amount.checked_add(reserve).is_none_or(|v| v > fresh.remaining)
    {
        return Refused;
    }
    NoRevote { approval_until, reserve }
}

fn fixture() -> (Window<'static>, Opening, Outcome, Next, Current) {
    let t = Terms { kind: 1, mode: WEIGHTED, duration_ms: None, quorum_bps: None };
    let w = Window::new(1, t, [15; 32], OPEN, &ORDER).unwrap();
    let result =
        w.tally(CLOSE, CLOSE, &[([1; 32], 1), ([2; 32], 2)], &[([1; 32], 1, OPEN), ([2; 32], 2, CLOSE - 1)]).unwrap();
    assert_eq!(result.winner, Some(ORDER[1]));
    let outcome = Outcome { ballot: w.digest, close: w.deadline(), result };
    let offer = Offer {
        network: [2; 32],
        champion: [3; 32],
        kind: 1,
        mode: WEIGHTED,
        revision: 4,
        policy: [5; 32],
        ballot: w.digest,
        winner: ORDER[1],
        asset: [6; 32],
        payment: Payment { recipient: [7; 32], amount: 7, mandate: 0 },
    };
    // Price 2 x 3 bytes + 3 x 4 RU = 18. Daily principal 3 + 7 = 10.
    // Total outflow 10 + 1 previously paid + 18 reserved = 29.
    let limits = Limits { per_act: 7, per_day: 10, total_out: 29, max_fee: 18, bytes: 3, work: 4 };
    let opening = Opening {
        offer,
        limits,
        original_session: [14; 32],
        original_end: OPEN + HOUR,
        result_expires: DEADLINE,
        payment_deadline: DEADLINE,
        envelope_expires: DEADLINE + HOUR,
    };
    let next = Next { id: [34; 32], eligible_from: START, end: END };
    let fresh = Current {
        offer,
        session: next.id,
        issued: START,
        expires: DEADLINE,
        grant_expires: DEADLINE,
        fresh_approvals: true,
        allowed: true,
        frozen: false,
        unused: Some(true),
        payer: offer.champion,
        limits,
        spent: 3,
        fees: 1,
        remaining: 25,
        address_funds: 7,
        fee_funds: 18,
        wire_bytes: 3,
        byte_price: 2,
        ru_price: 3,
        tip: 0,
        service_charge: 0,
    };
    (w, opening, outcome, next, fresh)
}

use Status::*;

#[test]
fn exact_winner_needs_no_new_vote_only_in_the_identified_next_session() {
    let (w, a, o, n, r) = fixture();
    let check = |at, x| review(&w, a, Some(&o), Some(n), at, x);
    assert_eq!(w.deadline(), CLOSE);
    assert_ne!(OPEN / DAY_MS, START / DAY_MS);
    assert_eq!(check(CLOSE - 1, r), Missing);
    assert_eq!(check(START - 1, r), Refused);
    for now in [START, END - 1] {
        assert_eq!(check(now, r), NoRevote { approval_until: END, reserve: 18 });
    }
    for session in [a.original_session, [35; 32]] {
        assert_eq!(check(START, Current { session, ..r }), Refused);
    }
    assert_eq!(check(END, r), Expired);
    let later = Current { session: [35; 32], issued: END + 1, ..r };
    assert_eq!(check(END + 1, later), Expired);
    assert_eq!(review(&w, a, Some(&o), None, START, r), Missing);
}

#[test]
fn original_deadline_wins_even_with_a_longer_new_permission() {
    let (w, a, o, n, r) = fixture();
    let n = Next { end: DEADLINE + HOUR, ..n };
    let r = Current { expires: n.end, grant_expires: n.end, ..r };
    let check = |at, x| review(&w, x, Some(&o), Some(n), at, r);
    assert_eq!(check(DEADLINE - 1, a), NoRevote { approval_until: DEADLINE, reserve: 18 });
    assert_eq!(check(DEADLINE, a), Expired);
    assert_eq!(check(START, Opening { result_expires: 0, ..a }), Refused);
    assert_eq!(check(START, Opening { result_expires: DEADLINE - 1, ..a }), Refused);
    assert_eq!(check(START, Opening { envelope_expires: DEADLINE - 1, ..a }), Refused);
    let gap = Next { eligible_from: DEADLINE, ..n };
    assert_eq!(review(&w, a, Some(&o), Some(gap), START, r), Expired);
}

#[test]
fn changed_amount_or_recipient_needs_a_new_vote() {
    let (w, a, o, n, r) = fixture();
    let c = a.offer;
    let p = c.payment;
    for offer in [
        Offer { payment: Payment { amount: 6, ..p }, ..c },
        Offer { payment: Payment { amount: 8, ..p }, ..c },
        Offer { payment: Payment { recipient: [8; 32], ..p }, ..c },
    ] {
        assert_eq!(review(&w, a, Some(&o), Some(n), START, Current { offer, ..r }), NewVote);
    }
}

#[test]
fn original_terms_and_exact_close_are_bound() {
    let (w, a, mut o, n, r) = fixture();
    let c = a.offer;
    for offer in [
        Offer { winner: ORDER[0], ..c },
        Offer { asset: [9; 32], ..c },
        Offer { revision: 5, ..c },
        Offer { policy: [14; 32], ..c },
        Offer { ballot: [8; 32], ..c },
        Offer { kind: 2, ..c },
        Offer { mode: 0, ..c },
        Offer { champion: [8; 32], ..c },
        Offer { network: [8; 32], ..c },
    ] {
        assert_eq!(review(&w, a, Some(&o), Some(n), START, Current { offer, ..r }), Refused);
    }
    assert_eq!(review(&w, a, None, Some(n), START, r), Missing);
    o.close += 1;
    assert_eq!(review(&w, a, Some(&o), Some(n), START, r), Refused);
    o.close -= 1;
    o.result.winner = Some(ORDER[0]);
    assert_eq!(review(&w, a, Some(&o), Some(n), START, r), Refused);
}

#[test]
fn no_reuse_without_independently_current_and_unused_approval() {
    let (w, a, o, n, r) = fixture();
    let check = |x| review(&w, a, Some(&o), Some(n), START, x);
    assert_eq!(check(Current { unused: None, ..r }), Missing);
    for changed in [
        Current { unused: Some(false), ..r },
        Current { issued: START - 1, ..r },
        Current { issued: START + 1, ..r },
        Current { fresh_approvals: false, ..r },
        Current { allowed: false, ..r },
        Current { grant_expires: START, ..r },
        Current { expires: START, ..r },
        Current { payer: [8; 32], ..r },
        Current { tip: 1, ..r },
        Current { service_charge: 1, ..r },
    ] {
        assert_eq!(check(changed), Refused);
    }
}

#[test]
fn freeze_does_not_extend_the_session_or_forgive_changed_terms() {
    let (w, a, o, n, r) = fixture();
    let check = |at, x| review(&w, a, Some(&o), Some(n), at, x);
    let held = Current { frozen: true, ..r };
    assert_eq!(check(START, held), Frozen);
    assert_eq!(check(END - 1, Current { allowed: false, ..r }), Refused);
    assert_eq!(check(END, held), Expired);
    assert_eq!(check(END, r), Expired);
}

#[test]
fn earlier_and_current_caps_each_bind_the_new_reserve() {
    let (w, a, o, n, r) = fixture();
    let c = a.limits;
    let check = |x, y| review(&w, x, Some(&o), Some(n), START, y);
    for limits in [
        Limits { per_act: 6, ..c },
        Limits { per_day: 9, ..c },
        Limits { total_out: 28, ..c },
        Limits { max_fee: 17, ..c },
    ] {
        assert_eq!(check(Opening { limits, ..a }, r), Refused);
        assert_eq!(check(a, Current { limits, ..r }), Refused);
    }
    for limits in
        [Limits { bytes: 4, ..c }, Limits { bytes: 2, ..c }, Limits { work: 5, ..c }, Limits { max_fee: 19, ..c }]
    {
        assert_eq!(check(a, Current { limits, ..r }), Refused);
    }
}

#[test]
fn actual_prices_and_available_budget_are_rechecked_without_rebilling_service() {
    let (w, a, o, n, r) = fixture();
    let check = |x| review(&w, a, Some(&o), Some(n), START, x);
    assert_eq!(check(Current { byte_price: 1, ..r }), NoRevote { approval_until: END, reserve: 15 });
    for changed in [
        Current { remaining: 24, ..r },
        Current { address_funds: 6, ..r },
        Current { fee_funds: 17, ..r },
        Current { byte_price: 3, ..r },
        Current { ru_price: 4, ..r },
        Current { spent: u128::MAX, ..r },
        Current { fees: u128::MAX, ..r },
        Current { byte_price: u128::MAX, ..r },
        Current { ru_price: u128::MAX, ..r },
    ] {
        assert_eq!(check(changed), Refused);
    }
}

#[test]
fn a_new_session_may_share_the_day_but_cannot_override_the_vote() {
    let (_, a, _, n, r) = fixture();
    let close = OPEN + 2 * HOUR;
    let n = Next { eligible_from: close + 1, end: close + HOUR, ..n };
    assert_eq!(OPEN / DAY_MS, n.eligible_from / DAY_MS);
    for mode in [APPROVE, VETO] {
        let t = Terms { kind: 1, mode, duration_ms: Some(2 * HOUR), quorum_bps: None };
        let w = Window::new(1, t, a.offer.ballot, OPEN, &[]).unwrap();
        let offer = Offer { mode, winner: w.digest, ..a.offer };
        let a = Opening { offer, ..a };
        let r = Current { offer, issued: n.eligible_from, ..r };
        for (choice, expected) in [(1, NoRevote { approval_until: n.end, reserve: 18 }), (2, Refused)] {
            let result = w.tally(close, close, &[([1; 32], 1)], &[([1; 32], choice, OPEN)]).unwrap();
            let outcome = Outcome { ballot: w.digest, close, result };
            assert_eq!(review(&w, a, Some(&outcome), Some(n), n.eligible_from, r), expected);
        }
    }
}

#[test]
fn fresh_signatures_cannot_reset_a_spent_vote() {
    let (w, a, o, n, r) = fixture();
    let check = |at, x| review(&w, a, Some(&o), Some(n), at, x);
    let later = START + 1;
    let renewed = Current { issued: later, ..r };
    assert_eq!(check(later, Current { unused: Some(false), ..renewed }), Refused);
    // An independent finding of non-use is still required after refusal.
    assert_eq!(check(START, Current { remaining: 0, ..r }), Refused);
    assert_eq!(check(later, Current { unused: None, ..renewed }), Missing);
    assert_eq!(check(later, renewed), NoRevote { approval_until: END, reserve: 18 });
    assert_eq!(check(END, renewed), Expired);
}

#[cfg(test)]
mod first;
