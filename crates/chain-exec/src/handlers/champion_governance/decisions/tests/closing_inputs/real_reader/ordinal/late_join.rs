//! Standalone, test-only closed-world reference. A typed proposal binding,
//! committee rank, authenticated actor, current state, exact close point and
//! conflicts are independently trusted inputs. No signature or authorization
//! is created. Accepted choices live only in the fixture's own memory.
use super::super::super::super::super::{
    closing::{Coverage, ResultAtClose, Terms, Window},
    Binding,
};
use super::*;
use std::collections::BTreeMap;

const OPEN: u64 = 1_800_000_000_000;
const END: u64 = OPEN + 86_400_000;
const DIGEST: B32 = [193; 32];
const FIRST: B32 = ORDER[0];
const SECOND: B32 = ORDER[1];

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum Refusal {
    Unavailable,
    Mismatch,
    Outside,
    Invalid,
    Ineligible,
    Duplicate,
    Overflow,
    Tally,
}

// The authority to admit a proposal is not under test. The bytes are the
// existing binding codec, with a separately attested rank and group.
#[derive(Clone, Eq, PartialEq)]
struct Admission {
    digest: B32,
    encoded: Vec<u8>,
    group: B32,
    ranked: [B32; 2],
}

fn bound() -> Admission {
    let b = Binding {
        champion: [205; 32],
        version: 1,
        source: [213; 32],
        op: lifecycle::CONSTITUTION,
        opens: OPEN,
        closes: END,
        expires: END + 1000,
    };
    Admission { digest: DIGEST, encoded: b.bytes(), group: G, ranked: ORDER }
}

#[derive(Clone, Copy)]
struct Current {
    id: B32,
    active: bool,
    member: bool,
    recused: Option<bool>,
    weight: Option<u128>,
}

impl Current {
    fn eligible(self, id: B32) -> Result<Option<u128>, Refusal> {
        if self.id != id || id == ZERO32 {
            return Err(Refusal::Mismatch);
        }
        let excluded = self.recused.ok_or(Refusal::Unavailable)?;
        let weight = self.weight.ok_or(Refusal::Unavailable)?;
        Ok((self.active && self.member && !excluded && weight > 0).then_some(weight))
    }
}

struct Cut {
    // Represents an independently authenticated instant. A late observation
    // cannot substitute for the actual close.
    binding: Admission,
    ms: u64,
    count: u64,
    people: BTreeMap<B32, Current>,
}

struct Choices {
    binding: Admission,
    by_identity: BTreeMap<B32, (u8, u64)>,
}

impl Choices {
    fn new() -> Self {
        Self { binding: bound(), by_identity: BTreeMap::new() }
    }

    fn check(&self, cut: &Cut) -> Result<Binding, Refusal> {
        if cut.binding != self.binding {
            return Err(Refusal::Mismatch);
        }
        let b = Binding::parse(&cut.binding.encoded).map_err(|_| Refusal::Invalid)?;
        if b.opens != OPEN
            || b.closes != END
            || b.expires <= b.closes
            || b.source == ZERO32
            || b.version == 0
            || self.binding.digest == ZERO32
        {
            return Err(Refusal::Invalid);
        }
        Ok(b)
    }

    // Sole writer, invoked for an already authenticated principal and
    // the block's trusted time. No E161 voter array, scores or opening
    // weights. The cast body supplies only the digest and choice number.
    fn record(&mut self, at: &Cut, who: B32, body: &chain_tx::schema::Value) -> Result<(), Refusal> {
        let b = self.check(at)?;
        let (digest, choice) = chain_tx::champion_governance::vote(body).map_err(|_| Refusal::Invalid)?;
        if digest != self.binding.digest {
            return Err(Refusal::Mismatch);
        }
        if at.ms < b.opens || at.ms >= b.closes {
            return Err(Refusal::Outside);
        }
        if usize::from(choice) > self.binding.ranked.len() {
            return Err(Refusal::Invalid);
        }
        let current = at.people.get(&who).ok_or(Refusal::Unavailable)?;
        if current.eligible(who)?.is_none() {
            return Err(Refusal::Ineligible);
        }
        if self.by_identity.contains_key(&who) {
            return Err(Refusal::Duplicate);
        }
        // The existing 96 differential reference needs the actual accepted
        // instant. A choice alone can never supply it.
        self.by_identity.insert(who, (choice, at.ms));
        Ok(())
    }

    fn finish(&self, at: &Cut) -> Result<ResultAtClose, Refusal> {
        let b = self.check(at)?;
        if at.ms != b.closes {
            return Err(Refusal::Outside);
        }
        if u64::try_from(at.people.len()).map_err(|_| Refusal::Overflow)? != at.count {
            return Err(Refusal::Unavailable);
        }
        // Numbered identities persist after leaving a group. Never infer
        // departure from a missing identity, even if the scalar count fits.
        if self.by_identity.keys().any(|id| !at.people.contains_key(id)) {
            return Err(Refusal::Unavailable);
        }
        let mut eligible = Vec::new();
        let mut total = 0u128;
        for (&id, &current) in &at.people {
            if let Some(w) = current.eligible(id)? {
                total = total.checked_add(w).ok_or(Refusal::Overflow)?;
                eligible.push((id, w));
            }
        }
        if total == 0 {
            return Err(Refusal::Unavailable);
        }
        let coverage = Coverage {
            eligible_count: u64::try_from(eligible.len()).map_err(|_| Refusal::Overflow)?,
            eligible_weight: total,
            cast_count: u64::try_from(self.by_identity.len()).map_err(|_| Refusal::Overflow)?,
        };
        // Per-kind defaults for this fixture are 24 hours and 5%.
        let terms = Terms { kind: 1, mode: 3, duration_ms: None, quorum_bps: None };
        let w =
            Window::new(1, terms, self.binding.digest, b.opens, &self.binding.ranked).map_err(|_| Refusal::Invalid)?;
        if w.deadline() != b.closes {
            return Err(Refusal::Mismatch);
        }
        let votes = self.by_identity.iter().map(|(&id, &(choice, ms))| Ok::<_, ()>((id, choice, ms)));
        w.tally_stream(b.closes, at.ms, coverage, eligible.into_iter().map(Ok::<_, ()>), votes)
            .map_err(|_| Refusal::Tally)
    }
}

fn point(s: &State, revision: u32) -> View {
    let admission = bound();
    let b = Binding::parse(&admission.encoded).unwrap();
    View {
        opens: b.opens,
        closes: b.closes,
        version: b.version,
        kind: b.op,
        champion: b.champion,
        source: b.source,
        action: admission.digest,
        group: admission.group,
        ..expect(s, revision, 0).view
    }
}

fn actual(s: &State, lists: &HeldLists, v: View, ms: u64, excluded: Option<B32>) -> Result<Cut, Refusal> {
    let binding = bound();
    let b = Binding::parse(&binding.encoded).map_err(|_| Refusal::Invalid)?;
    if s.roots() != (v.root, v.registration)
        || v.group != binding.group
        || v.action != binding.digest
        || v.version != b.version
        || v.source != b.source
        || v.champion != b.champion
        || v.kind != b.op
        || v.basis != Basis::Tdh
        || v.opens != b.opens
        || v.closes != b.closes
    {
        return Err(Refusal::Mismatch);
    }
    let current: Group = typed::get(s, &keys::group(&G)).map_err(|_| Refusal::Unavailable)?;
    let day = tdh::current_day(s).map_err(|_| Refusal::Unavailable)?.ok_or(Refusal::Unavailable)?;
    if day.wallet_root != v.weight_source
        || u64::from(day.day) != v.completed_cycle
        || current.version != v.group_version
    {
        return Err(Refusal::Mismatch);
    }
    let reference = GroupRef { group_id: G, version: 0 };
    let mut people = BTreeMap::new();
    let end = numbers::next(s, KIND, &ZERO32).map_err(|_| Refusal::Unavailable)?;
    if end != 4 {
        return Err(Refusal::Unavailable);
    }
    for number in 1..end {
        let id = numbers::id_of(s, KIND, &ZERO32, number).map_err(|_| Refusal::Unavailable)?;
        if numbers::number_of(s, KIND, &ZERO32, &id).map_err(|_| Refusal::Unavailable)? != Some(number) {
            return Err(Refusal::Mismatch);
        }
        let principal: Principal = typed::get(s, &keys::principal(&id)).map_err(|_| Refusal::Unavailable)?;
        let active =
            principal.kind == Principal::PERSON && principal.status == Principal::ACTIVE && !principal.is_champion();
        let meter = Meter::unlimited();
        let mut r = Reader::for_principal(id, ms, 3700, lists, &meter);
        let member = r.is_member(s, &reference, false).map_err(|_| Refusal::Unavailable)?;
        let weight = r.cap(s).map_err(|_| Refusal::Unavailable)?;
        let item = Current { id, active, member, weight: Some(weight), recused: Some(excluded == Some(id)) };
        if people.insert(id, item).is_some() {
            return Err(Refusal::Duplicate);
        }
    }
    Ok(Cut { binding, ms, count: 3, people })
}

fn observe(out: ResultAtClose, eligible: u128, needed: u128, turnout: u128, excluded: u64, winner: B32) {
    assert_eq!(out.eligible, eligible);
    assert_eq!(out.needed, needed);
    assert_eq!(out.turnout, turnout);
    assert_eq!(out.excluded_casts, excluded);
    assert_eq!(out.winner, Some(winner));
}

#[test]
fn late_legacy_group_joiner_can_vote_and_close_uses_new_weight_and_recusal() {
    let [a, b, c] = ids();
    let mut s = fixture();
    let mut lists = HeldLists::new();
    set_day(&mut s, &mut lists, 9, [11, 3, 5]);
    set_group(&mut s, 1, b);
    let old = point(&s, 1);
    let mut choices = Choices::new();
    let open = actual(&s, &lists, old, OPEN, None).unwrap();
    choices.record(&open, a, &cast(&DIGEST, 1)).unwrap();
    choices.record(&open, b, &cast(&DIGEST, 1)).unwrap();
    assert_eq!(choices.record(&open, c, &cast(&DIGEST, 2)), Err(Refusal::Ineligible));
    assert_eq!(choices.by_identity.len(), 2);

    set_group(&mut s, 2, c);
    set_day(&mut s, &mut lists, 10, [14, 4, 9]);
    let joined = point(&s, 2);
    let blocked = actual(&s, &lists, joined, OPEN + 1, Some(c)).unwrap();
    assert_eq!(choices.record(&blocked, c, &cast(&DIGEST, 2)), Err(Refusal::Ineligible));
    let admitted = actual(&s, &lists, joined, END - 1, None).unwrap();
    choices.record(&admitted, c, &cast(&DIGEST, 2)).unwrap();
    assert_eq!(choices.record(&admitted, c, &cast(&DIGEST, 1)), Err(Refusal::Duplicate));
    assert_eq!(choices.by_identity.get(&c), Some(&(2, END - 1)));
    assert_eq!(choices.by_identity.get(&b), Some(&(1, OPEN)));

    // A's 14 and C's 9 at the last cast would have selected the first rank.
    // At the exact close B remains outside, A has three and C has eleven.
    set_day(&mut s, &mut lists, 11, [3, 12, 11]);
    let at = point(&s, 2);
    let before = s.roots();
    let sparse = s.witness(&proofs(at));
    assert!(matches!(actual(&s, &lists, joined, END, None), Err(Refusal::Mismatch)));
    for source in [&s, &sparse] {
        let end = |excluded| actual(source, &lists, at, END, excluded).unwrap();
        observe(choices.finish(&end(None)).unwrap(), 14, 1, 14, 1, SECOND);
        observe(choices.finish(&end(Some(a))).unwrap(), 11, 1, 11, 2, SECOND);
        observe(choices.finish(&end(Some(c))).unwrap(), 3, 1, 3, 2, FIRST);
        assert_eq!(choices.record(&end(None), c, &cast(&DIGEST, 1)), Err(Refusal::Outside));
    }
    assert_eq!(s.roots(), before);
    assert_eq!(choices.by_identity.len(), 3);
}

// Large synthetic control. Only the three-person test runs the actual
// group/TDH reader. This fixture creates the same complete lookup interface
// at scale without materializing or mutating network state.
fn scale(n: u32, through: u32, ms: u64) -> Cut {
    let people = (1..=n)
        .map(|i| {
            let id = key(i);
            (id, Current { id, member: i <= through, active: true, recused: Some(false), weight: Some(1) })
        })
        .collect();
    Cut { binding: bound(), ms, count: n.into(), people }
}

#[test]
fn all_4097_acceptances_cross_the_old_cap_and_reprice_once_at_close() {
    let mut choices = Choices::new();
    let at_open = scale(4097, 64, OPEN);
    let late = scale(4097, 4097, END - 1);
    assert_eq!(choices.record(&at_open, key(65), &cast(&DIGEST, 1)), Err(Refusal::Ineligible));
    for i in (1..=4097u32).rev() {
        let at = if i <= 64 { &at_open } else { &late };
        let choice = if i <= 2048 { 1 } else { 2 };
        choices.record(at, key(i), &cast(&DIGEST, choice)).unwrap();
    }
    assert_eq!(choices.by_identity.len(), 4097);
    assert_eq!(choices.by_identity[&key(64)], (1, OPEN));
    assert_eq!(choices.by_identity[&key(65)], (1, END - 1));
    let all_open = scale(4097, 4097, OPEN);
    let mut opened = Choices::new();
    opened.record(&all_open, key(4097), &cast(&DIGEST, 2)).unwrap();
    assert_eq!(opened.by_identity[&key(4097)], (2, OPEN));
    let mut end = scale(4097, 4097, END);
    // 2048 to 2049. Each unit enters coverage exactly once.
    observe(choices.finish(&end).unwrap(), 4097, 205, 4097, 0, SECOND);
    // Transfer one unit from candidate two to candidate one.
    end.people.get_mut(&key(2049)).unwrap().weight = Some(0);
    end.people.get_mut(&key(2)).unwrap().weight = Some(2);
    observe(choices.finish(&end).unwrap(), 4097, 205, 4097, 1, FIRST);
    // Removing one first-choice unit now ties at 2048 each. The first
    // candidate sorts after the second, so digest sorting would fail.
    end.people.get_mut(&key(1)).unwrap().member = false;
    assert!(FIRST > SECOND);
    observe(choices.finish(&end).unwrap(), 4096, 205, 4096, 2, FIRST);
    end.people.get_mut(&key(2)).unwrap().recused = Some(true);
    observe(choices.finish(&end).unwrap(), 4094, 205, 4094, 3, SECOND);
    assert_eq!(choices.by_identity.len(), 4097);
}

#[test]
fn a_changed_binding_or_invalid_clock_cannot_reserve_a_vote() {
    let mut choices = Choices::new();
    let one = key(1);
    let body = cast(&DIGEST, 1);
    for time in [OPEN - 1, END, END + 1] {
        assert_eq!(choices.record(&scale(1, 1, time), one, &body), Err(Refusal::Outside));
    }
    let live = scale(1, 1, OPEN);
    for choice in [0, 3, 9] {
        assert_eq!(choices.record(&live, one, &cast(&DIGEST, choice)), Err(Refusal::Invalid));
    }
    assert_eq!(choices.record(&live, one, &cast(&[147; 32], 1)), Err(Refusal::Mismatch));
    let mutate: [fn(&mut Admission); 7] = [
        |r| r.encoded[32] ^= 1,
        |r| r.encoded[36] ^= 1,
        |r| r.encoded[78] ^= 1,
        |r| r.ranked.swap(0, 1),
        |r| r.ranked[0][0] ^= 1,
        |r| r.digest[0] ^= 1,
        |r| r.group[0] ^= 1,
    ];
    for change in mutate {
        let mut wrong = scale(1, 1, OPEN);
        change(&mut wrong.binding);
        assert_eq!(choices.record(&wrong, one, &body), Err(Refusal::Mismatch));
    }
    let mut gap = scale(1, 1, OPEN);
    gap.people.get_mut(&one).unwrap().recused = None;
    assert_eq!(choices.record(&gap, one, &body), Err(Refusal::Unavailable));
    assert!(choices.by_identity.is_empty());
    choices.record(&live, one, &body).unwrap();
    let saved = choices.by_identity.clone();
    for change in mutate {
        let mut wrong = scale(1, 1, END);
        change(&mut wrong.binding);
        assert!(matches!(choices.finish(&wrong), Err(Refusal::Mismatch)));
    }
    for time in [END - 1, END + 1] {
        assert!(matches!(choices.finish(&scale(1, 1, time)), Err(Refusal::Outside)));
    }
    assert_eq!(choices.by_identity, saved);
    observe(choices.finish(&scale(1, 1, END)).unwrap(), 1, 1, 1, 0, FIRST);
}

#[test]
fn incomplete_or_overflowing_cuts_preserve_all_choices() {
    let mut choices = Choices::new();
    let a = key(1);
    let b = key(2);
    let first = scale(2, 2, OPEN);
    for id in [a, b] {
        choices.record(&first, id, &cast(&DIGEST, 1)).unwrap();
    }
    let saved = choices.by_identity.clone();
    let mut bad = scale(2, 2, END);
    bad.people.get_mut(&b).unwrap().id = a;
    assert!(matches!(choices.finish(&bad), Err(Refusal::Mismatch)));
    bad.people.get_mut(&b).unwrap().id = b;
    bad.people.get_mut(&b).unwrap().weight = None;
    assert!(matches!(choices.finish(&bad), Err(Refusal::Unavailable)));
    bad.people.remove(&b);
    assert!(matches!(choices.finish(&bad), Err(Refusal::Unavailable)));
    let mut other = bad.people[&a];
    other.id = key(3);
    bad.people.insert(other.id, other);
    assert!(matches!(choices.finish(&bad), Err(Refusal::Unavailable)));
    let mut end = scale(2, 2, END);
    end.people.get_mut(&a).unwrap().weight = Some(u128::MAX);
    assert!(matches!(choices.finish(&end), Err(Refusal::Overflow)));
    end.people.get_mut(&b).unwrap().recused = Some(true);
    observe(choices.finish(&end).unwrap(), u128::MAX, u128::MAX / 20 + 1, u128::MAX, 1, FIRST);
    end.people.get_mut(&a).unwrap().recused = Some(true);
    assert!(matches!(choices.finish(&end), Err(Refusal::Unavailable)));
    assert_eq!(choices.by_identity, saved);
}

mod frozen_cut;
