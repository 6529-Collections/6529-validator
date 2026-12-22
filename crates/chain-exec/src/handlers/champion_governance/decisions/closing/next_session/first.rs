//! Scalar follow-up to the detached payment model. A supplied fact means
//! an independent authority already verified the session, its position,
//! the policy, the subject and the eligibility classification. This model
//! neither builds those facts nor infers eligibility from a signature,
//! funding, a term boundary or a UTC day. It performs no transfer.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Eligibility {
    Pending,
    Ineligible,
    Eligible,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Session {
    // Ordinal in the independently certified session order, unrelated
    // to transaction order, a signing key's term or a payment wake.
    ordinal: u64,
    previous: B32,
    id: B32,
    start: u64,
    end: u64,
}

#[derive(Clone, Copy)]
struct Fact {
    offer: Offer,
    session: Session,
    eligibility: Eligibility,
}

#[derive(Debug, PartialEq, Eq)]
enum Progress {
    Waiting,
    Skipped,
    Pinned,
    Ended,
}

struct Ticket {
    opening: Opening,
    outcome: Outcome,
    ordinal: u64,
    last_id: B32,
    last_start: u64,
    observed: BTreeSet<B32>,
    uncertain: Option<Session>,
    pinned: Option<Session>,
    ended: bool,
    used: bool,
}

impl Ticket {
    fn threshold(&self) -> u64 {
        self.outcome.close.max(self.opening.original_end)
    }

    // There is deliberately no observation clock. An eligible session
    // discovered after it expired remains the unique successor.
    fn advance(&mut self, fact: Option<Fact>) -> Progress {
        if self.ended {
            return Progress::Ended;
        }
        if self.pinned.is_some() {
            return Progress::Pinned;
        }
        let Some(fact) = fact else { return Progress::Waiting };
        let s = fact.session;
        if fact.offer != self.opening.offer
            || self.ordinal.checked_add(1) != Some(s.ordinal)
            || s.previous != self.last_id
            || s.id == [0; 32]
            || self.observed.contains(&s.id)
            || s.start < self.last_start
            || s.start >= s.end
            || self.uncertain.is_some_and(|previous| previous != s)
        {
            return Progress::Waiting;
        }
        if fact.eligibility == Eligibility::Pending {
            self.uncertain = Some(s);
            return Progress::Waiting;
        }
        self.uncertain = None;
        self.ordinal = s.ordinal;
        self.last_id = s.id;
        self.last_start = s.start;
        self.observed.insert(s.id);
        let threshold = self.threshold();
        // An eligible replacement may already be open at vote close.
        // Only an interval ending at or before the boundary has no
        // time available for a fresh authorization.
        if fact.eligibility == Eligibility::Ineligible || s.end <= threshold {
            return Progress::Skipped;
        }
        self.pinned = Some(s);
        Progress::Pinned
    }

    fn next(&self) -> Option<Next> {
        self.pinned.map(|s| Next { id: s.id, eligible_from: s.start.max(self.threshold()), end: s.end })
    }

    // An independently established termination is final. A freeze
    // or a missing proof cannot trigger this transition.
    fn terminate(&mut self, offer: Offer) {
        if self.opening.offer == offer {
            self.ended = true;
        }
    }
}

type Decision = (B32, B32, B32);

fn decision(o: Offer) -> Decision {
    (o.network, o.champion, o.ballot)
}

// The original decision locates one slot. The original winner, policy,
// revision and exact payment are immutable in its Offer. A new wake or
// fresh action digest never allocates another slot. This test map models
// retention only. It cannot establish authority or perform durable writes.
#[derive(Default)]
struct Book(BTreeMap<Decision, Ticket>);

struct Submission {
    wake: u64,
    digest: B32,
    current: Current,
}

// Caller-supplied outcome of the current attempt only. This scalar
// distinguishes eligibility from irrevocable use. It does not perform
// or reconstruct any signature, transfer, charge or transaction.
#[derive(Clone, Copy)]
enum Disposition {
    Uncommitted,
    Applied,
    ChargedFailure,
}

impl Book {
    // The input is already a certified decision. This map only checks
    // one-slot uniqueness and retains the supplied facts in memory.
    fn add(&mut self, opening: Opening, outcome: Outcome, ordinal: u64, earliest_start: u64) -> bool {
        let id = opening.original_session;
        let key = decision(opening.offer);
        if id == [0; 32] || outcome.ballot != opening.offer.ballot || self.0.contains_key(&key) {
            return false;
        }
        self.0.insert(
            key,
            Ticket {
                opening,
                outcome,
                ordinal,
                last_id: id,
                last_start: earliest_start,
                observed: BTreeSet::from([id]),
                uncertain: None,
                pinned: None,
                ended: false,
                used: false,
            },
        );
        true
    }

    // The existing review compares the fresh offer with the exact
    // original effect. An irreversible admission uses the approval,
    // including a chargeable late failure. A preview
    // and any pre-admission refusal leave the same pin available.
    fn attempt(&mut self, w: &Window<'_>, request: Submission, now: u64, disposition: Disposition) -> Status {
        let fresh = request.current;
        let Some(t) = self.0.get_mut(&decision(fresh.offer)) else { return Status::Missing };
        if t.used || t.ended {
            return Status::Refused;
        }
        if request.digest == [0; 32] || request.wake != now / chain_tx::champions::DAY_MS {
            return Status::Refused;
        }
        let Some(next) = t.next() else { return Status::Missing };
        let status = review(w, t.opening, Some(&t.outcome), Some(next), now, fresh);
        if !matches!(disposition, Disposition::Uncommitted) && matches!(&status, Status::NoRevote { .. }) {
            t.used = true;
        }
        status
    }
}

fn start() -> (Window<'static>, Book, Decision, Fact) {
    let (w, p, o, next, _) = fixture();
    let mut b = Book::default();
    let first = Fact {
        offer: p.offer,
        session: Session {
            ordinal: 42,
            previous: p.original_session,
            id: next.id,
            start: next.eligible_from,
            end: next.end,
        },
        eligibility: Eligibility::Eligible,
    };
    assert!(b.add(p, o, 41, OPEN));
    (w, b, decision(p.offer), first)
}

fn later(first: Fact) -> Fact {
    let session = first.session;
    let id = (1..=255u8).map(|i| [i; 32]).find(|id| *id != session.previous && *id != session.id).unwrap();
    Fact { session: Session { id, ordinal: session.ordinal + 1, previous: session.id, ..session }, ..first }
}

fn request(now: u64, tag: u8) -> Submission {
    Submission { wake: now / chain_tx::champions::DAY_MS, digest: [tag; 32], current: fixture().4 }
}

fn allowed(status: Status) -> bool {
    matches!(status, Status::NoRevote { .. })
}

#[test]
fn a_gap_or_an_uncertain_first_session_never_selects_the_second() {
    let (w, mut b, key, first) = start();
    let t = b.0.get_mut(&key).unwrap();
    let second = later(first);
    assert_eq!(t.advance(None), Progress::Waiting);
    assert_eq!(t.advance(Some(second)), Progress::Waiting);
    let pending = Fact { eligibility: Eligibility::Pending, ..first };
    assert_eq!(t.advance(Some(pending)), Progress::Waiting);
    let changed = Session { end: first.session.end + 1, ..first.session };
    assert_eq!(t.advance(Some(Fact { session: changed, ..first })), Progress::Waiting);
    assert_eq!(t.advance(Some(second)), Progress::Waiting);
    assert!(t.next().is_none());
    assert!(!allowed(b.attempt(&w, request(START, 8), START, Disposition::Applied)));
    let t = b.0.get_mut(&key).unwrap();
    assert!(!t.used);
    assert_eq!(t.advance(Some(first)), Progress::Pinned);
    assert_eq!(t.next().unwrap().id, first.session.id);
}

#[test]
fn same_day_changes_require_a_confirmed_ineligible_predecessor() {
    let (w, mut b, key, first) = start();
    let mut before = first;
    before.eligibility = Eligibility::Ineligible;
    before.session.id = later(first).session.id;
    let mut second = first;
    second.session.previous = before.session.id;
    second.session.ordinal += 1;
    let t = b.0.get_mut(&key).unwrap();
    assert_eq!(t.advance(Some(before)), Progress::Skipped);
    assert_eq!(t.advance(Some(before)), Progress::Waiting);
    assert_eq!(t.advance(Some(second)), Progress::Pinned);
    assert!(allowed(b.attempt(&w, request(START, 8), START, Disposition::Applied)));
}

#[test]
fn delayed_discovery_pins_an_expired_session_even_if_a_later_one_is_live() {
    let (w, mut b, key, first) = start();
    let mut second = later(first);
    second.session.start = END;
    second.session.end = DEADLINE;
    let t = b.0.get_mut(&key).unwrap();
    assert_eq!(t.advance(Some(first)), Progress::Pinned);
    assert_eq!(t.advance(Some(second)), Progress::Pinned);
    assert_eq!(t.next().unwrap().id, first.session.id);
    assert!(!allowed(b.attempt(&w, request(END, 8), END, Disposition::Applied)));
    let mut fresh = request(END + 1, 9);
    fresh.current.session = second.session.id;
    fresh.current.issued = END;
    assert!(!allowed(b.attempt(&w, fresh, END + 1, Disposition::Applied)));
    assert!(!b.0[&key].used);
}

#[test]
fn an_open_replacement_qualifies_at_close_and_cannot_slide() {
    let (w, mut b, key, mut first) = start();
    let t = b.0.get_mut(&key).unwrap();
    let cut = t.threshold();
    assert_eq!(cut, t.outcome.close);
    first.session.start = cut - 1;
    // The discarded interpretation would have skipped this session.
    let strict_new_session = first.session.start >= cut;
    assert!(!strict_new_session);
    assert_eq!(t.advance(Some(first)), Progress::Pinned);
    let mut second = later(first);
    second.session.start = cut;
    assert_eq!(t.advance(Some(second)), Progress::Pinned);
    let chosen = t.next().unwrap();
    assert_eq!((chosen.id, chosen.eligible_from), (first.session.id, cut));
    let mut before = request(cut - 1, 8);
    before.current.issued = cut - 1;
    assert!(!allowed(b.attempt(&w, before, cut - 1, Disposition::Applied)));
    let mut exact = request(cut, 9);
    exact.current.issued = cut;
    assert!(matches!(
        b.attempt(&w, exact, cut, Disposition::Applied),
        Status::NoRevote { approval_until, reserve: 18 } if approval_until == chosen.end
    ));
}

#[test]
fn an_open_session_cannot_extend_the_original_payment_deadline() {
    let (w, mut b, key, mut first) = start();
    let t = b.0.get_mut(&key).unwrap();
    let deadline = t.opening.payment_deadline;
    first.session.start = t.threshold() - 1;
    first.session.end = deadline + 1;
    assert_eq!(t.advance(Some(first)), Progress::Pinned);
    assert!(matches!(
        b.attempt(&w, request(START, 8), START, Disposition::Uncommitted),
        Status::NoRevote { approval_until, .. } if approval_until == deadline
    ));
    assert!(!allowed(b.attempt(&w, request(deadline, 9), deadline, Disposition::Applied)));
    assert!(!b.0[&key].used);
}

#[test]
fn an_interval_ending_at_the_boundary_does_not_overlap() {
    let (_, mut b, key, mut first) = start();
    let t = b.0.get_mut(&key).unwrap();
    first.session.start = t.threshold() - 1;
    first.session.end = t.threshold();
    assert_eq!(t.advance(Some(first)), Progress::Skipped);
    assert!(t.next().is_none());
}

#[test]
fn reordered_relabelled_or_wrapped_positions_cannot_advance_the_cursor() {
    let (_, mut b, key, first) = start();
    let t = b.0.get_mut(&key).unwrap();
    for problem in 0..6 {
        let mut f = first;
        match problem {
            0 => f.session.previous = [0; 32],
            1 => f.session.id = first.session.previous,
            2 => f.session.start = f.session.end,
            3 => f.offer.policy[0] ^= 1,
            4 => f.session.id = [0; 32],
            _ => {
                t.last_start = first.session.start + 1;
                f.session.start = first.session.start;
            }
        }
        assert_eq!(t.advance(Some(f)), Progress::Waiting);
    }
    assert_eq!(t.ordinal, 41);
    t.last_start = OPEN;
    t.ordinal = u64::MAX;
    let mut wrapped = first;
    wrapped.session.ordinal = 0;
    assert_eq!(t.advance(Some(wrapped)), Progress::Waiting);
}

#[test]
fn lost_budget_freeze_or_missing_permission_never_burns_the_pin() {
    let (w, mut b, key, first) = start();
    assert_eq!(b.0.get_mut(&key).unwrap().advance(Some(first)), Progress::Pinned);
    for problem in 0..5 {
        let mut fresh = request(START, 8);
        match problem {
            0 => fresh.current.remaining = 0,
            1 => fresh.current.frozen = true,
            2 => fresh.current.fresh_approvals = false,
            3 => fresh.current.unused = None,
            _ => fresh.current.allowed = false,
        }
        assert!(!allowed(b.attempt(&w, fresh, START, Disposition::Applied)));
        assert!(!b.0[&key].used);
    }
    assert!(allowed(b.attempt(&w, request(START + 1, 9), START + 1, Disposition::Applied)));
}

#[test]
fn a_new_effect_or_a_reopened_decision_never_gets_a_second_slot() {
    let (w, mut b, key, first) = start();
    assert_eq!(b.0.get_mut(&key).unwrap().advance(Some(first)), Progress::Pinned);
    for problem in 0..3 {
        let mut fresh = request(START, 8);
        match problem {
            0 => fresh.current.offer.payment.amount += 1,
            1 => fresh.current.offer.payment.recipient[0] ^= 1,
            _ => fresh.current.offer.winner[0] ^= 1,
        }
        let expected = if problem == 2 { Status::Refused } else { Status::NewVote };
        assert_eq!(b.attempt(&w, fresh, START, Disposition::Applied), expected);
    }
    let (_, mut p, o, _, _) = fixture();
    p.offer.winner[0] ^= 1;
    assert!(!b.add(p, o, 42, OPEN));
    assert!(!b.0[&key].used);
}

#[test]
fn only_one_irrevocable_use_survives_a_new_digest_or_wake() {
    for terminal in [Disposition::Applied, Disposition::ChargedFailure] {
        let (w, mut b, key, first) = start();
        assert_eq!(b.0.get_mut(&key).unwrap().advance(Some(first)), Progress::Pinned);
        assert!(allowed(b.attempt(&w, request(START, 8), START, Disposition::Uncommitted)));
        assert!(!b.0[&key].used);
        assert!(allowed(b.attempt(&w, request(START, 9), START, terminal)));
        assert!(b.0[&key].used);
        for i in 1..=96u8 {
            let (_, mut p, mut o, _, _) = fixture();
            match i % 3 {
                0 => p.offer.network[0] ^= i,
                1 => p.offer.champion[0] ^= i,
                _ => p.offer.ballot[0] ^= i,
            }
            o.ballot = p.offer.ballot;
            assert!(b.add(p, o, 41, OPEN));
            assert!(b.0[&key].used);
        }
        for now in [START, START + 1, START + chain_tx::champions::DAY_MS] {
            let mut fresh = request(now, 10);
            fresh.current.issued = now;
            assert_eq!(decision(fresh.current.offer), key);
            assert!(matches!(b.attempt(&w, fresh, now, Disposition::Applied), Status::Refused));
        }
        let (_, p, o, _, _) = fixture();
        assert!(!b.add(p, o, 41, OPEN));
        assert!(b.0[&key].used);
    }
}

#[test]
fn confirmed_termination_cannot_be_reopened_by_a_later_session() {
    let (w, mut b, key, first) = start();
    let t = b.0.get_mut(&key).unwrap();
    assert_eq!(t.advance(Some(first)), Progress::Pinned);
    t.terminate(first.offer);
    assert_eq!(t.advance(Some(later(first))), Progress::Ended);
    assert_eq!(t.next().unwrap().id, first.session.id);
    assert!(!allowed(b.attempt(&w, request(START, 8), START, Disposition::Applied)));
    assert!(!b.0[&key].used);
}
