//! Synthetic consumer of one independently authenticated cut at D.
//!
//! The test deliberately compares two different cuts. It does not choose
//! which one the Network authorizes or infer either cut from a later head.
//! The commitment to the approved action, signed ranking, crossing, group
//! selection and conflict facts is supplied separately by the fixture.
//! No live handler, snapshot producer, fee or storage schema is added.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PhaseAtClose {
    Parent,
    Scheduled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Frozen {
    view: View,
    phase: PhaseAtClose,
    prior_ms: u64,
    crossing_ms: u64,
    ranked: [B32; 2],
    // Authenticated NumberCounter.next, not the number of eligible voters.
    end: u64,
}

fn pinned(s: &State, revision: u32, phase: PhaseAtClose) -> Frozen {
    let mut v = point(s, revision);
    // These synthetic positions are distinct even at the same deadline.
    v.close_point = Point { height: if phase == PhaseAtClose::Parent { 149 } else { 150 }, transaction: 0, ordinal: 0 };
    Frozen {
        view: v,
        phase,
        prior_ms: END - 30_000,
        crossing_ms: END,
        ranked: ORDER,
        end: numbers::next(s, KIND, &ZERO32).unwrap(),
    }
}

impl Frozen {
    fn check(self, s: &State) -> Result<(), Refusal> {
        let v = self.view;
        let admission = bound();
        let binding = Binding::parse(&admission.encoded).map_err(|_| Refusal::Invalid)?;
        if v.action != admission.digest
            || v.champion != binding.champion
            || v.version != binding.version
            || v.source != binding.source
            || v.kind != binding.op
            || v.opens != binding.opens
            || v.closes != binding.closes
            || v.group != admission.group
            || self.ranked != admission.ranked
            || v.basis != Basis::Tdh
            || v.proposed >= v.close_point
            || self.prior_ms < v.opens
            || self.prior_ms >= v.closes
            || self.crossing_ms < v.closes
            || s.roots() != (v.root, v.registration)
        {
            return Err(Refusal::Mismatch);
        }
        // next() normalizes an empty domain to one. Here the fixture is
        // populated and a missing counter is never evidence of emptiness.
        s.get(&keys::number_counter(KIND, &ZERO32)).map_err(|_| Refusal::Unavailable)?.ok_or(Refusal::Unavailable)?;
        let end = numbers::next(s, KIND, &ZERO32).map_err(|_| Refusal::Unavailable)?;
        let group: Group = typed::get(s, &keys::group(&v.group)).map_err(|_| Refusal::Unavailable)?;
        let day = tdh::current_day(s).map_err(|_| Refusal::Unavailable)?.ok_or(Refusal::Unavailable)?;
        if self.end != end
            || group.version != v.group_version
            || u64::from(day.day) != v.completed_cycle
            || day.wallet_root != v.weight_source
        {
            return Err(Refusal::Mismatch);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ConflictFact {
    cut: Frozen,
    identity: B32,
    excluded: bool,
}

struct InputAt<'a> {
    cut: Frozen,
    state: &'a State,
    lists: &'a HeldLists,
    facts: BTreeMap<B32, ConflictFact>,
}

fn input_at<'a>(cut: Frozen, state: &'a State, lists: &'a HeldLists, who: &[B32]) -> InputAt<'a> {
    // The fixture attests a separate, explicit non-conflict for each
    // subject. The lookup below never manufactures one on a missing row.
    let mut facts = BTreeMap::new();
    for &identity in who {
        let fact = ConflictFact { cut, identity, excluded: false };
        assert!(facts.insert(identity, fact).is_none());
    }
    InputAt { cut, state, lists, facts }
}

impl InputAt<'_> {
    fn lookup(&self, number: u64) -> Result<Current, Refusal> {
        if number == 0 || number >= self.cut.end {
            return Err(Refusal::Mismatch);
        }
        let s = self.state;
        let v = self.cut.view;
        let id = numbers::id_of(s, KIND, &ZERO32, number).map_err(|_| Refusal::Unavailable)?;
        let back = numbers::number_of(s, KIND, &ZERO32, &id).map_err(|_| Refusal::Unavailable)?;
        if id == ZERO32 || back != Some(number) {
            return Err(Refusal::Mismatch);
        }
        let fact = self.facts.get(&id).ok_or(Refusal::Unavailable)?;
        if fact.cut != self.cut || fact.identity != id {
            return Err(Refusal::Mismatch);
        }
        let p: Principal = typed::get(s, &keys::principal(&id)).map_err(|_| Refusal::Unavailable)?;
        // This comparison covers PERSON only. It assigns no voting right to
        // another principal kind or to a second wallet of the same person.
        if p.kind != Principal::PERSON || p.is_champion() {
            return Err(Refusal::Unavailable);
        }
        let group = GroupRef { group_id: v.group, version: 0 };
        let meter = Meter::unlimited();
        let mut reader = Reader::for_principal(id, v.closes, 3700, self.lists, &meter);
        let member = reader.is_member(s, &group, false).map_err(|_| Refusal::Unavailable)?;
        let weight = reader.cap(s).map_err(|_| Refusal::Unavailable)?;
        Ok(Current {
            id,
            active: p.status == Principal::ACTIVE,
            member,
            recused: Some(fact.excluded),
            weight: Some(weight),
        })
    }
}

// Test-only materialization for an independent comparison with the
// incumbent sorted consumer. Registration order is not identity order.
// No allocation or unlimited meter here is a production cost estimate.
struct Projection {
    expected: Frozen,
    next: u64,
    people: BTreeMap<B32, Current>,
}

impl Projection {
    fn begin(expected: Frozen) -> Self {
        Self { expected, next: 1, people: BTreeMap::new() }
    }

    // A failed page consumes the continuation, never a usable partial cut.
    fn page(mut self, source: &InputAt<'_>, order: &[u64]) -> Result<Self, Refusal> {
        if source.cut != self.expected {
            return Err(Refusal::Mismatch);
        }
        self.expected.check(source.state)?;
        if !(1..=CHUNK).contains(&order.len()) {
            return Err(Refusal::Invalid);
        }
        for &number in order {
            if number != self.next || number >= self.expected.end {
                return Err(Refusal::Mismatch);
            }
            let current = source.lookup(number)?;
            if self.people.insert(current.id, current).is_some() {
                return Err(Refusal::Duplicate);
            }
            self.next = number.checked_add(1).ok_or(Refusal::Overflow)?;
        }
        Ok(self)
    }

    fn finish(self, terminal: Option<Frozen>) -> Result<Cut, Refusal> {
        if terminal.ok_or(Refusal::Unavailable)? != self.expected {
            return Err(Refusal::Mismatch);
        }
        let count = u64::try_from(self.people.len()).map_err(|_| Refusal::Overflow)?;
        if self.next != self.expected.end || count.checked_add(1) != Some(self.next) || count == 0 {
            return Err(Refusal::Unavailable);
        }
        Ok(Cut { binding: bound(), ms: self.expected.view.closes, count, people: self.people })
    }
}

fn resolve(expected: Frozen, source: &InputAt<'_>) -> Result<Cut, Refusal> {
    let mut p = Projection::begin(expected);
    for n in 1..expected.end {
        p = p.page(source, &[n])?;
    }
    p.finish(Some(expected))
}

fn three(amounts: [u64; 3], votes: &[(B32, u8)]) -> (State, HeldLists, Choices) {
    let mut s = fixture();
    let mut lists = HeldLists::new();
    set_day(&mut s, &mut lists, 9, amounts);
    set_group(&mut s, 1, ids()[1]);
    let opened = actual(&s, &lists, point(&s, 1), OPEN, None).unwrap();
    let mut choices = Choices::new();
    for &(person, choice) in votes {
        choices.record(&opened, person, &cast(&DIGEST, choice)).unwrap();
    }
    (s, lists, choices)
}

fn four() -> (State, HeldLists, Choices, [B32; 4]) {
    let [a, b, c] = ids();
    let (mut s, mut lists, choices) = three([6, 4, 7], &[(a, 1), (b, 2)]);
    let d = key(4);
    let address = [14; 20];
    let who = [a, b, c, d];
    // A new nonvoter enters after the two earlier votes. B later leaves.
    let principal = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        anchor: address,
        wallets: 1,
        created_height: 2,
        ..Default::default()
    };
    typed::put(&mut s, &keys::principal(&d), &principal).unwrap();
    typed::put(&mut s, &keys::bound_at(&d, 0), &BoundAt { address }).unwrap();
    let link =
        AddressBinding { principal_id: d, via: crate::membership::VIA_IMPORTED, bound_cycle: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&address), &link).unwrap();
    records::write(&mut s, &keys::principal_address(&d, &address), vec![]).unwrap();
    numbers::assign(&mut s, numbers::kind::BOUND_ADDRESS, &d, &address_word(&address), 2).unwrap();
    assert_eq!(numbers::assign(&mut s, KIND, &ZERO32, &d, 2).unwrap(), 4);
    let leaves = [6u64, 4, 7, 94]
        .into_iter()
        .enumerate()
        .map(|(i, amount)| TdhLeaf {
            wallet: [11 + i as u8; 20],
            cid: who[i],
            identity_tdh: amount,
            wallet_tdh: amount,
            wallet_count: 1,
        })
        .collect();
    let (wallet_root, changes_root) = lists.insert(10, leaves, vec![]).unwrap();
    let day = TdhDay { wallet_root, changes_root, wallet_count: 4, ..Default::default() };
    typed::put(&mut s, &keys::tdh_day(10), &day).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
    set_group(&mut s, 2, d);
    (s, lists, choices, who)
}

fn four_proofs(at: Frozen) -> BTreeSet<Vec<u8>> {
    let d = key(4);
    let mut held = proofs(at.view);
    held.extend([
        keys::number_to_id(KIND, &ZERO32, 4),
        keys::id_to_number(KIND, &ZERO32, &d),
        keys::principal(&d),
        keys::bound_at(&d, 0),
        keys::address_binding(&[14; 20]),
        keys::principal_address(&d, &[14; 20]),
    ]);
    held
}

#[test]
fn equal_deadlines_do_not_make_parent_and_scheduled_cuts_interchangeable() {
    let [a, b, _] = ids();
    let (mut s, mut lists, choices) = three([6, 4, 7], &[(a, 1), (b, 2)]);
    let prior = pinned(&s, 1, PhaseAtClose::Parent);
    let first = input_at(prior, &s, &lists, &ids());
    let before = resolve(prior, &first).unwrap();
    observe(choices.finish(&before).unwrap(), 10, 1, 10, 0, FIRST);
    let started = Projection::begin(prior).page(&first, &[1]).unwrap();

    // Hypothetical ordered change before a separately attested cut at D.
    // This is a contrast, not an assertion of block transition policy.
    set_day(&mut s, &mut lists, 10, [4, 6, 7]);
    let after = pinned(&s, 1, PhaseAtClose::Scheduled);
    assert_eq!(prior.view.closes, after.view.closes);
    assert_ne!((prior.view.root, prior.view.registration), (after.view.root, after.view.registration));
    let second = input_at(after, &s, &lists, &ids());
    assert!(matches!(started.page(&second, &[2, 3]), Err(Refusal::Mismatch)));
    assert!(matches!(resolve(prior, &second), Err(Refusal::Mismatch)));
    let changed = resolve(after, &second).unwrap();
    observe(choices.finish(&changed).unwrap(), 10, 1, 10, 0, SECOND);
    observe(choices.finish(&before).unwrap(), 10, 1, 10, 0, FIRST);
}

#[test]
fn a_slot_gap_and_late_service_cannot_reprice_the_frozen_choice() {
    let [a, b, c] = ids();
    let (mut s, mut lists, choices) = three([4, 6, 7], &[(a, 1), (b, 2)]);
    let mut seal = pinned(&s, 1, PhaseAtClose::Parent);
    seal.prior_ms = END - 60_000;
    seal.crossing_ms = END + 30_000;
    let retained = s.witness(&proofs(seal.view));
    set_group(&mut s, 2, c);
    set_day(&mut s, &mut lists, 10, [9, 1, 3]);
    let wrong = input_at(seal, &s, &lists, &ids());
    assert!(matches!(resolve(seal, &wrong), Err(Refusal::Mismatch)));
    let data = input_at(seal, &retained, &lists, &ids());
    let close = resolve(seal, &data).unwrap();
    assert_eq!(close.ms, END);
    observe(choices.finish(&close).unwrap(), 10, 1, 10, 0, SECOND);
    for (prior_ms, crossing_ms) in [(END, END + 1), (END - 2, END - 1)] {
        let invalid = Frozen { prior_ms, crossing_ms, ..seal };
        assert!(matches!(invalid.check(&retained), Err(Refusal::Mismatch)));
    }
}

#[test]
fn the_fourth_registration_counts_once_even_without_a_ballot() {
    let (s, lists, choices, who) = four();
    let [a, b, _, d] = who;
    let seal = pinned(&s, 2, PhaseAtClose::Parent);
    assert_eq!(seal.end, 5);
    assert_eq!(numbers::number_of(&s, KIND, &ZERO32, &d).unwrap(), Some(4));
    let sparse = s.witness(&four_proofs(seal));
    let original = choices.by_identity.clone();
    for state in [&s, &sparse] {
        let source = input_at(seal, state, &lists, &who);
        let cut = Projection::begin(seal)
            .page(&source, &[1, 2, 3])
            .unwrap()
            .page(&source, &[4])
            .unwrap()
            .finish(Some(seal))
            .unwrap();
        assert_eq!(cut.count, 4);
        assert_eq!(cut.people[&a].eligible(a), Ok(Some(6)));
        assert_eq!(cut.people[&b].eligible(b), Ok(None));
        assert_eq!(cut.people[&d].eligible(d), Ok(Some(94)));
        assert!(!choices.by_identity.contains_key(&d));
        observe(choices.finish(&cut).unwrap(), 100, 5, 6, 1, FIRST);
    }
    assert_eq!(choices.by_identity, original);
    assert_eq!(s.roots(), (seal.view.root, seal.view.registration));
}

#[test]
fn missing_point_proof_is_neither_absence_nor_an_abstention() {
    let (s, lists, choices, who) = four();
    let seal = pinned(&s, 2, PhaseAtClose::Parent);
    let d = who[3];
    let original = choices.by_identity.clone();
    for missing in [
        keys::number_counter(KIND, &ZERO32),
        keys::number_to_id(KIND, &ZERO32, 4),
        keys::id_to_number(KIND, &ZERO32, &d),
        keys::principal(&d),
        keys::group(&G),
        keys::group_def(&G, 2),
        keys::meta(),
        keys::tdh_day(10),
    ] {
        let mut held = four_proofs(seal);
        assert!(s.get(&missing).unwrap().is_some());
        assert!(held.remove(&missing));
        let partial = s.witness(&held);
        let source = input_at(seal, &partial, &lists, &who);
        assert!(matches!(resolve(seal, &source), Err(Refusal::Unavailable)));
    }
    assert_eq!(choices.by_identity, original);
}

#[test]
fn conflicts_are_checked_even_for_departed_voters_and_nonvoters() {
    let (s, lists, choices, who) = four();
    let [a, b, c, d] = who;
    let seal = pinned(&s, 2, PhaseAtClose::Parent);
    for id in [b, c, d] {
        let mut source = input_at(seal, &s, &lists, &who);
        source.facts.remove(&id);
        assert!(matches!(resolve(seal, &source), Err(Refusal::Unavailable)));
    }
    let mut source = input_at(seal, &s, &lists, &who);
    source.facts.get_mut(&b).unwrap().identity = a;
    assert!(matches!(resolve(seal, &source), Err(Refusal::Mismatch)));
    let mut source = input_at(seal, &s, &lists, &who);
    source.facts.get_mut(&c).unwrap().cut.view.conflicts[0] ^= 1;
    assert!(matches!(resolve(seal, &source), Err(Refusal::Mismatch)));

    // Compare a new, independently attested exclusion set, never a change
    // to the facts under the original commitment.
    let mut different = seal;
    different.view.conflicts[0] ^= 1;
    let mut recusal = input_at(different, &s, &lists, &who);
    recusal.facts.get_mut(&d).unwrap().excluded = true;
    assert!(matches!(resolve(seal, &recusal), Err(Refusal::Mismatch)));
    let reduced = resolve(different, &recusal).unwrap();
    observe(choices.finish(&reduced).unwrap(), 6, 1, 6, 1, FIRST);
    assert_eq!(choices.by_identity.len(), 2);
}

#[test]
fn raw_prefix_requires_every_number_and_one_exact_terminal() {
    let (s, lists, _, who) = four();
    let cut = pinned(&s, 2, PhaseAtClose::Parent);
    let source = input_at(cut, &s, &lists, &who);
    let start = || Projection::begin(cut);
    for bad in [&[0u64][..], &[2], &[1, 3], &[1, 2, 2], &[1, 2, 3, 4, 5]] {
        assert!(matches!(start().page(&source, bad), Err(Refusal::Mismatch)));
    }
    assert!(matches!(start().page(&source, &[]), Err(Refusal::Invalid)));
    assert!(matches!(start().page(&source, &[1; CHUNK + 1]), Err(Refusal::Invalid)));
    let short = start().page(&source, &[1, 2, 3]).unwrap();
    assert!(matches!(short.finish(Some(cut)), Err(Refusal::Unavailable)));
    let full = || start().page(&source, &[1, 2, 3, 4]).unwrap();
    assert!(matches!(full().page(&source, &[5]), Err(Refusal::Mismatch)));
    assert!(matches!(full().finish(None), Err(Refusal::Unavailable)));
    let mut stale = cut;
    stale.view.group_version -= 1;
    assert!(matches!(full().finish(Some(stale)), Err(Refusal::Mismatch)));
    assert_eq!(full().finish(Some(cut)).unwrap().count, 4);
}

#[test]
fn the_applied_wallet_list_and_abstainer_weight_determine_quorum() {
    let a = ids()[0];
    let (mut s, mut lists, choices) = three([5, 95, 7], &[(a, 2)]);
    let exact = pinned(&s, 1, PhaseAtClose::Parent);
    let good = input_at(exact, &s, &lists, &ids());
    let initial = resolve(exact, &good).unwrap();
    observe(choices.finish(&initial).unwrap(), 100, 5, 5, 0, SECOND);

    // Same cycle, same wallet count, same total, different allocation.
    let (_, other, _) = three([6, 94, 7], &[]);
    let changed = input_at(exact, &s, &other, &ids());
    assert!(matches!(resolve(exact, &changed), Err(Refusal::Unavailable)));
    let empty = HeldLists::new();
    let missing = input_at(exact, &s, &empty, &ids());
    assert!(matches!(resolve(exact, &missing), Err(Refusal::Unavailable)));

    // Only the abstaining member's weight changes. The same five units
    // now miss the configured quorum; the ranked fallback stays first.
    set_day(&mut s, &mut lists, 10, [5, 96, 7]);
    let next = pinned(&s, 1, PhaseAtClose::Scheduled);
    let source = input_at(next, &s, &lists, &ids());
    let later = resolve(next, &source).unwrap();
    observe(choices.finish(&later).unwrap(), 101, 6, 5, 0, FIRST);
    assert_eq!(choices.by_identity.len(), 1);
}

#[test]
fn stale_views_cannot_reorder_the_precommitted_tie() {
    let [a, b, _] = ids();
    let (s, lists, choices) = three([5, 5, 7], &[(a, 1), (b, 2)]);
    let expected = pinned(&s, 1, PhaseAtClose::Parent);
    let original = input_at(expected, &s, &lists, &ids());
    let mutations: [fn(&mut Frozen); 12] = [
        |q| q.end -= 1,
        |q| q.view.root[0] ^= 1,
        |q| q.view.registration[0] ^= 1,
        |q| q.view.weight_source[0] ^= 1,
        |q| q.view.completed_cycle += 1,
        |q| q.view.group_version += 1,
        |q| q.view.close_point.ordinal += 1,
        |q| q.view.action[0] ^= 1,
        |q| q.view.ranking[0] ^= 1,
        |q| q.ranked.swap(0, 1),
        |q| q.phase = PhaseAtClose::Scheduled,
        |q| q.crossing_ms += 1,
    ];
    for alter in mutations {
        let mut stale = expected;
        alter(&mut stale);
        let offered = input_at(stale, &s, &lists, &ids());
        assert!(matches!(resolve(expected, &offered), Err(Refusal::Mismatch)));
    }
    // Also reject a wrong view that is internally consistent with the
    // source's own labels but contradicts the actual state or binding.
    for alter in &mutations[..6] {
        let mut false_view = expected;
        alter(&mut false_view);
        assert!(matches!(false_view.check(&s), Err(Refusal::Mismatch)));
    }
    let mut reversed = expected;
    reversed.ranked.reverse();
    assert!(matches!(reversed.check(&s), Err(Refusal::Mismatch)));
    let tied = resolve(expected, &original).unwrap();
    assert!(FIRST > SECOND);
    observe(choices.finish(&tied).unwrap(), 10, 1, 10, 0, FIRST);
}
