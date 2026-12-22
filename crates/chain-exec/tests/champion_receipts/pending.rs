use super::*;

// This fixture consumes an already approved fee. It does not quote
// the fee or debit the Champion's unrestricted balance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HoldCharge {
    quote: Id,
    pending: Pending,
    fee: u128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Holds {
    champion: Scope,
    records: BTreeMap<(u64, u16), (Position, HoldCharge)>,
    waiting: BTreeMap<Position, Pending>,
    last: Option<Position>,
}

impl Holds {
    fn record(
        &mut self,
        book: &Book,
        at: Position,
        charge: HoldCharge,
        reserve: Option<&mut Budget>,
    ) -> Result<Outcome, Refusal> {
        let pending = charge.pending;
        let act = pending.act;
        let id = (act.wake, act.index);
        if act.scope != self.champion || charge.quote == ZERO {
            return Err(Refusal::Scope);
        }
        if let Some(&(original, stored)) = self.records.get(&id) {
            if stored != charge || at < original {
                return Err(Refusal::Conflict);
            }
            return Ok(Outcome::Duplicate { original });
        }
        if self.last.is_some_and(|last| at <= last) {
            return Err(Refusal::Position);
        }
        let origin = pending.origin;
        let saved = book.admitted.get(&origin.at).ok_or(Refusal::Stale)?;
        if origin.at >= at || saved.source != origin.source || saved.certificate.act != act {
            return Err(Refusal::Stale);
        }
        book.proof_for(&saved.certificate, origin.at)?;
        if pending.amount != act.amount
            || pending.budget_id != act.budget_id
            || !pending.is_choice(saved.certificate.poll.as_ref())
        {
            return Err(Refusal::Stale);
        }
        let budget = reserve.ok_or(Refusal::Budget)?;
        if budget.scope != self.champion || budget.id == ZERO || budget.id != pending.budget_id {
            return Err(Refusal::Budget);
        }
        budget.remaining = budget.remaining.checked_sub(charge.fee).ok_or(Refusal::Insufficient)?;
        self.records.insert(id, (at, charge));
        self.waiting.insert(at, pending);
        self.last = Some(at);
        Ok(Outcome::Applied { fee: charge.fee })
    }

    // Return the front item to the ordinary execution checks, or
    // remove it if current authority has lapsed. A worker may never
    // use the next item's clearance to drop an earlier item.
    fn check_front(
        &mut self,
        book: &Book,
        live: &Observed<'_>,
        current: Option<Allowance>,
    ) -> Result<Disposition, Refusal> {
        let (at, pending) = self.waiting.first_key_value().ok_or(Refusal::Position)?;
        if live.act != pending.act || book.scope != self.champion || *at >= live.at {
            return Err(Refusal::Position);
        }
        let disposition = match book.admitted.get(&pending.origin.at) {
            Some(record) => pending.resume(book, &record.certificate, live, current),
            None => Disposition::Discard,
        };
        if disposition != Disposition::Wait {
            self.waiting.pop_first();
        }
        Ok(disposition)
    }
}

#[test]
fn each_hold_has_one_charge_and_only_the_front_item_can_return() {
    let (mut book, first) = opened();
    let mut queue = Holds { champion: SUBJECT, records: BTreeMap::new(), waiting: BTreeMap::new(), last: None };
    let mut cert = approved(&first);
    cert.act.amount = 7;
    let next = CertifiedAct { act: Act { index: 4, digest: [31; 32], ..cert.act }, ..cert.clone() };
    let a = book.admit(&cert, &observe(&first, &cert, NEXT), [91; 32]).unwrap();
    let b = book.admit(&next, &observe(&first, &next, LAST), [92; 32]).unwrap();
    let one = Position { transaction: 4, ordinal: 0, ..LAST };
    let two = Position { ordinal: 1, ..one };
    let charge = |act: Act, origin| HoldCharge {
        quote: [41; 32],
        pending: Pending { origin, act, budget_id: [42; 32], amount: 7, submitted: act.digest },
        fee: 3,
    };
    let mut balance = Budget { scope: SUBJECT, id: [42; 32], remaining: 2 };
    let empty = queue.clone();
    assert_eq!(queue.record(&book, one, charge(cert.act, b), Some(&mut balance)), Err(Refusal::Stale));
    for submitted in [ZERO, next.act.digest] {
        let mut wrong = charge(cert.act, a);
        wrong.pending.submitted = submitted;
        assert_eq!(queue.record(&book, one, wrong, Some(&mut balance)), Err(Refusal::Stale));
    }
    assert_eq!(queue.record(&book, one, charge(cert.act, a), None), Err(Refusal::Budget));
    assert_eq!(queue.record(&book, one, charge(cert.act, a), Some(&mut balance)), Err(Refusal::Insufficient));
    let mut other = Budget { id: [43; 32], remaining: 200, ..balance };
    assert_eq!(queue.record(&book, one, charge(cert.act, a), Some(&mut other)), Err(Refusal::Budget));
    assert_eq!((balance.remaining, other.remaining), (2, 200));
    assert_eq!(queue, empty);
    balance.remaining = 15;
    assert_eq!(queue.record(&book, one, charge(cert.act, a), Some(&mut balance)), Ok(Outcome::Applied { fee: 3 }));
    assert_eq!(queue.record(&book, two, charge(next.act, b), Some(&mut balance)), Ok(Outcome::Applied { fee: 3 }));
    let before = queue.clone();
    let pos = Position { transaction: two.transaction + 1, ..two };
    let paused = Observed { frozen: true, ..observe(&first, &cert, pos) };
    let after = observe(&first, &next, pos);
    assert_eq!(queue.check_front(&book, &after, None), Err(Refusal::Position));
    assert_eq!(queue.check_front(&book, &paused, None), Ok(Disposition::Wait));
    assert_eq!(
        queue.record(&book, pos, charge(cert.act, a), Some(&mut balance)),
        Ok(Outcome::Duplicate { original: one })
    );
    assert_eq!(queue, before);
    assert_eq!(balance.remaining, 9);
    let lifted = Observed { frozen: false, ..paused };
    assert_eq!(queue.check_front(&book, &lifted, None), Ok(Disposition::Discard));
    assert_eq!(queue.waiting.len(), 1);
    let fresh = Allowance {
        origin: b,
        act: next.act,
        at: pos,
        amount: 7,
        budget: balance,
        normal_fee: 2,
        latest_settled: None,
        winner: None,
        candidate: next.act.digest,
        per_act: 7,
        remaining_today: 7,
    };
    assert_eq!(queue.check_front(&book, &after, Some(fresh)), Ok(Disposition::SubmitForExecution));
    assert!(queue.waiting.is_empty());
    assert_eq!(
        queue.record(&book, pos, charge(next.act, b), Some(&mut balance)),
        Ok(Outcome::Duplicate { original: two })
    );
    assert!(queue.waiting.is_empty());
    assert_eq!(balance.remaining, 9);
}
