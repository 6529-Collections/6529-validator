//! CH.13 points 43, 67 and 68. Test-only alternatives. No envelope,
//! state key, policy default, signer or live draw uses these models.
use chain_tx::{
    hash::{keccak256_parts, B32, ZERO32},
    rules::Rules,
};
use std::collections::BTreeSet;

#[test]
fn unresolved_operations_have_no_dispatch() {
    for mut r in [Rules::rule19_preview([8; 32]), Rules::rule19_devnet([8; 32])] {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            r.version = version;
            // Only the separate finding has a definition. This network
            // cannot activate its joint-only handler.
            assert!(!r.accepts_op(0x1114, 1));
            assert!(!r.runs(0x1114, 2));
            for code in [0x1109, 0x1111] {
                assert!(!r.runs(code, 1));
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Threshold {
    Majority,
    TwoThirds,
}

// A hypothetical anonymous vote service supplies only the aggregate
// for the exact case and the TDH weight of its drawn electorate. These
// fixtures do not provide anonymity or a proof of sortition.
#[derive(Clone, Copy)]
struct Tally {
    case: B32,
    draw: B32,
    eligible: u64,
    yes: u64,
    no: u64,
}

#[derive(Debug, PartialEq, Clone)]
struct Appeal {
    case: B32,
    member: B32,
    draw: B32,
    native: bool,
    before: i64,
    after: i64,
    applied_version: u64,
    closed: bool,
    forbid_until: u64,
}
#[derive(Debug, PartialEq)]
enum Refusal {
    Evidence,
    Ineligible,
    Quorum,
    Threshold,
    Superseded,
    Repeat,
    External,
    InvalidTerm,
}

impl Appeal {
    fn decide(
        &mut self,
        claimant: B32,
        tally: Tally,
        current: &mut (u64, i64),
        now: u64,
        term: u64,
        threshold: Threshold,
    ) -> Result<(), Refusal> {
        if self.closed {
            return Err(Refusal::Repeat);
        }
        if !self.native {
            return Err(Refusal::External);
        }
        if claimant == ZERO32 || claimant != self.member {
            return Err(Refusal::Ineligible);
        }
        if tally.case != self.case
            || tally.draw != self.draw
            || tally.case == ZERO32
            || tally.draw == ZERO32
            || tally.eligible == 0
        {
            return Err(Refusal::Evidence);
        }
        let votes = tally.yes.checked_add(tally.no).filter(|n| *n <= tally.eligible).ok_or(Refusal::Evidence)?;
        // Half the drawn weight as one provisional quorum.
        if u128::from(votes) * 2 < u128::from(tally.eligible) {
            return Err(Refusal::Quorum);
        }
        let accepted = match threshold {
            Threshold::Majority => tally.yes > tally.no,
            Threshold::TwoThirds => u128::from(tally.yes) * 3 >= u128::from(votes) * 2,
        };
        if !accepted {
            return Err(Refusal::Threshold);
        }
        if *current != (self.applied_version, self.after) {
            return Err(Refusal::Superseded);
        }
        let end = now.checked_add(term).filter(|t| *t > now).ok_or(Refusal::InvalidTerm)?;
        let version = current.0.checked_add(1).ok_or(Refusal::Superseded)?;
        *current = (version, self.before);
        self.forbid_until = end;
        self.closed = true;
        Ok(())
    }
    fn repeat_allowed(&self, case: B32, now: u64) -> bool {
        case != self.case || now >= self.forbid_until
    }
}

#[test]
fn appeal_restores_only_the_current_native_action() {
    let a = Appeal {
        case: [1; 32],
        member: [2; 32],
        draw: [3; 32],
        native: true,
        before: 14,
        after: -5,
        applied_version: 12,
        closed: false,
        forbid_until: 0,
    };
    let t = Tally { case: a.case, draw: a.draw, eligible: 100, yes: 31, no: 21 };
    let member = a.member;
    let original = (12, -5);
    let check = |mut case: Appeal, who, tally, mut current, term, reason| {
        let snapshot = (case.clone(), current);
        assert_eq!(case.decide(who, tally, &mut current, 100, term, Threshold::Majority), Err(reason));
        assert_eq!((case, current), snapshot);
    };
    check(a.clone(), [9; 32], t, original, 5, Refusal::Ineligible);
    check(Appeal { native: false, ..a.clone() }, member, t, original, 5, Refusal::External);
    check(a.clone(), member, Tally { draw: [8; 32], ..t }, original, 5, Refusal::Evidence);
    check(a.clone(), member, Tally { case: [8; 32], ..t }, original, 5, Refusal::Evidence);
    check(a.clone(), member, Tally { yes: u64::MAX, ..t }, original, 5, Refusal::Evidence);
    check(a.clone(), member, Tally { yes: 28, ..t }, original, 5, Refusal::Quorum);
    check(a.clone(), member, Tally { yes: 25, no: 25, ..t }, original, 5, Refusal::Threshold);
    check(a.clone(), member, t, (13, -5), 5, Refusal::Superseded);
    check(a.clone(), member, t, original, 0, Refusal::InvalidTerm);
    check(a.clone(), member, t, original, u64::MAX, Refusal::InvalidTerm);
    let mut current = original;
    let mut strict = a.clone();
    assert_eq!(strict.decide(member, t, &mut current, 100, 5, Threshold::TwoThirds), Err(Refusal::Threshold));
    assert_eq!(strict, a);
    let mut simple = a;
    simple.decide(member, t, &mut current, 100, 5, Threshold::Majority).unwrap();
    assert_eq!(current, (13, 14));
    assert!(!simple.repeat_allowed(t.case, 104));
    assert!(simple.repeat_allowed([8; 32], 104));
    assert!(simple.repeat_allowed(t.case, 105));
    check(simple, member, t, current, 5, Refusal::Repeat);
    strict.decide(member, Tally { yes: 40, no: 20, ..t }, &mut (12, -5), 100, 5, Threshold::TwoThirds).unwrap();
}

// A subject fixes the target and the anchor before the sample is drawn.
// The later mix and eligible pool are synthetic inputs, never caller
// assertions in a transaction.
#[derive(Clone, Copy)]
enum Source {
    Wake { runner: B32 },
    Review { approver: B32 },
    Plant { approver: B32, approved: bool },
}
#[derive(Clone, Copy)]
struct Subject {
    champion: B32,
    digest: B32,
    root: B32,
    epoch: u64,
    source: Source,
}

#[derive(Clone, Copy)]
struct Draw<'a> {
    mix: B32,
    epoch: u64,
    pool: &'a [B32],
    sample_bps: u16,
}

impl Subject {
    fn auditors(&self, draw: Draw<'_>) -> Result<(B32, Vec<B32>), Refusal> {
        if [self.champion, self.digest, self.root, draw.mix].contains(&ZERO32)
            || draw.epoch != self.epoch.checked_add(1).ok_or(Refusal::Evidence)?
            || draw.sample_bps > 10_000
            || draw.pool.len() > 64
            || !draw.pool.windows(2).all(|w| w[0] < w[1])
        {
            return Err(Refusal::Evidence);
        }
        let (target, n, kind) = match self.source {
            Source::Wake { runner } => (runner, 1, 1),
            Source::Review { approver } => (approver, 2, 2),
            Source::Plant { approver, approved: true } => (approver, 1, 3),
            Source::Plant { approved: false, .. } => return Err(Refusal::Ineligible),
        };
        if target == ZERO32 || target == self.champion {
            return Err(Refusal::Ineligible);
        }
        let seed = keccak256_parts(&[
            b"CH.sample.test",
            &self.champion,
            &self.digest,
            &self.root,
            &[kind],
            &target,
            &draw.epoch.to_be_bytes(),
            &draw.mix,
        ]);
        let sample = u64::from_be_bytes(seed[..8].try_into().unwrap()) % 10_000;
        if sample >= u64::from(draw.sample_bps) {
            return Err(Refusal::Ineligible);
        }
        let mut pool: Vec<_> =
            draw.pool.iter().copied().filter(|id| ![target, self.champion, ZERO32].contains(id)).collect();
        if pool.len() < n {
            return Err(Refusal::Ineligible);
        }
        pool.sort_by_key(|id| keccak256_parts(&[b"CH.reviewer.test", &seed, id]));
        pool.truncate(n);
        pool.sort();
        Ok((target, pool))
    }
}

#[derive(Default, Debug, PartialEq, Clone)]
struct Findings {
    counted: BTreeSet<(B32, B32)>,
    excluded: BTreeSet<(B32, B32)>,
}
#[derive(Clone, Copy)]
enum Scope {
    One,
    All,
}
impl Findings {
    fn excluded(&self, id: B32, target: B32) -> bool {
        self.excluded.contains(&(id, target)) || self.excluded.contains(&(ZERO32, target))
    }
    fn apply(&mut self, subject: Subject, draw: Draw<'_>, attestations: &[B32], scope: Scope) -> Result<(), Refusal> {
        let (target, required) = subject.auditors(draw)?;
        if required != attestations || required.iter().any(|id| self.excluded(subject.champion, *id)) {
            return Err(Refusal::Evidence);
        }
        if !self.counted.insert((subject.champion, subject.digest)) {
            return Err(Refusal::Repeat);
        }
        let id = match scope {
            Scope::One => subject.champion,
            Scope::All => ZERO32,
        };
        self.excluded.insert((id, target));
        Ok(())
    }
}

#[test]
fn later_mix_and_independent_reaudit() {
    let runner = [8; 32];
    let wake = Subject { champion: [1; 32], digest: [2; 32], root: [3; 32], epoch: 4, source: Source::Wake { runner } };
    let pool = [[1; 32], [4; 32], [5; 32], [6; 32], [8; 32]];
    let draw = Draw { mix: [7; 32], epoch: 5, pool: &pool, sample_bps: 10_000 };
    let review = Subject { source: Source::Review { approver: runner }, ..wake };
    let plant = Subject { source: Source::Plant { approver: runner, approved: true }, ..wake };
    let mut f = Findings::default();
    assert_eq!(f.apply(wake, Draw { epoch: 4, ..draw }, &[], Scope::All), Err(Refusal::Evidence));
    assert_eq!(f.apply(wake, Draw { sample_bps: 0, ..draw }, &[], Scope::All), Err(Refusal::Ineligible));
    assert_eq!(f.apply(wake, Draw { pool: &[[4; 32]; 2], ..draw }, &[], Scope::All), Err(Refusal::Evidence));
    assert_eq!(f.apply(wake, draw, &[runner], Scope::All), Err(Refusal::Evidence));
    let no = Subject { source: Source::Plant { approver: runner, approved: false }, ..wake };
    assert_eq!(f.apply(no, draw, &[], Scope::All), Err(Refusal::Ineligible));
    let (_, judges) = review.auditors(draw).unwrap();
    assert_eq!(judges.len(), 2);
    assert!(!judges.contains(&runner) && !judges.contains(&wake.champion));
    assert_eq!(f.apply(review, draw, &judges[..1], Scope::All), Err(Refusal::Evidence));
    assert_eq!(f.apply(review, draw, &[judges[0]; 2], Scope::All), Err(Refusal::Evidence));
    assert_eq!(f, Findings::default());
    for subject in [review, wake, plant] {
        let (_, judges) = subject.auditors(draw).unwrap();
        for scope in [Scope::One, Scope::All] {
            let mut ledger = Findings::default();
            ledger.apply(subject, draw, &judges, scope).unwrap();
            assert!(ledger.excluded(wake.champion, runner));
            assert_eq!(ledger.excluded([9; 32], runner), matches!(scope, Scope::All));
            let old = ledger.clone();
            assert_eq!(ledger.apply(subject, draw, &judges, scope), Err(Refusal::Repeat));
            assert_eq!(ledger, old);
        }
    }
}
