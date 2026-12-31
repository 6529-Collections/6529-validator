//! Sparse reference for a numbered join at one fixed close point. The
//! admitted proposal, close point and party proof are independent inputs.
//! This test never projects a timestamp from the choice-only marker and
//! never uses a registration number as a signing identity.

use super::super::super::super::{lifecycle, open, read, vote, Cx, Fail, KeyBuilder};
use super::super::super::{cast, context, profile, setup, snapshot};
use super::*;
use crate::{Block, Signer};
use chain_tx::TxHeader;
use std::collections::BTreeSet;

const KIND: u8 = numbers::kind::PRINCIPAL;
const ORDER: [B32; 2] = [[244; 32], [1; 32]];

fn at(family: u16, action: &B32) -> Vec<u8> {
    KeyBuilder::new(family).b32(action).build()
}
fn marker(action: &B32, id: &B32) -> Vec<u8> {
    KeyBuilder::new(0xe162).b32(action).b32(id).build()
}

// Authenticated order is provided independently. A digest sort cannot
// replace this order even where a running total appears tied.
#[derive(Debug, Clone, Copy)]
struct Close {
    v: View,
    expires: u64,
    ranked: [B32; 2],
    quorum: u16,
    last: u64,
}

impl Close {
    fn check(&self, s: &State) -> Result<(), Missing> {
        let v = self.v;
        if s.roots() != (v.root, v.registration)
            || v.opens >= v.closes
            || v.closes >= self.expires
            || v.action == ZERO32
            || v.source == ZERO32
            || v.proposed > v.close_point
            || v.basis != Basis::Tdh
            || self.ranked.contains(&ZERO32)
            || self.ranked[0] == self.ranked[1]
            || !(1..=10_000).contains(&self.quorum)
        {
            return Err(Missing::Position);
        }
        // Bind all E175 fields. The digest lives in the key.
        let mut binding = v.champion.to_vec();
        binding.extend(v.version.to_be_bytes());
        binding.extend(v.source);
        binding.extend(v.kind.to_be_bytes());
        let mut head = v.champion.to_vec();
        for ms in [v.opens, v.closes, self.expires] {
            binding.extend(ms.to_be_bytes());
            head.extend(ms.to_be_bytes());
        }
        if read(s, &at(0xe175, &v.action)).map_err(|_| Missing::Unavailable)?.ok_or(Missing::Evidence)? != binding {
            return Err(Missing::Position);
        }
        // E161 only confirms this fixture's admitted terms. Neither the
        // opening voters nor running scores are close-time entitlements.
        head.push(3);
        head.extend(self.quorum.to_be_bytes());
        head.push(2);
        for candidate in self.ranked {
            head.extend(candidate);
        }
        let row = read(s, &at(0xe161, &v.action)).map_err(|_| Missing::Unavailable)?.ok_or(Missing::Evidence)?;
        let rest = row.strip_prefix(head.as_slice()).ok_or(Missing::Position)?;
        let n = usize::from(*rest.first().ok_or(Missing::Evidence)?);
        if !(1..=64).contains(&n) || rest.len() != 1 + 49 * n + 128 {
            return Err(Missing::Evidence);
        }
        // No synthetic default "empty" counter and no truncated domain.
        s.get(&keys::number_counter(KIND, &ZERO32)).map_err(|_| Missing::Unavailable)?.ok_or(Missing::Evidence)?;
        if numbers::next(s, KIND, &ZERO32).map_err(|_| Missing::Unavailable)?
            != self.last.checked_add(1).ok_or(Missing::Overflow)?
        {
            return Err(Missing::Incomplete);
        }
        let group: Group = typed::get(s, &keys::group(&v.group)).map_err(|_| Missing::Unavailable)?;
        let day = tdh::current_day(s).map_err(|_| Missing::Unavailable)?.ok_or(Missing::Evidence)?;
        if group.version != v.group_version
            || day.wallet_root != v.weight_source
            || u64::from(day.day) != v.completed_cycle
        {
            return Err(Missing::Position);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Choice {
    ProvenAbsent,
    ChoiceOnly(u8),
}

// Distinct from an acceptance with a verified point and timestamp. Old
// marker existence is never silently promoted to an accepted cast record.
fn observed(s: &State, action: &B32, id: &B32) -> Result<Choice, Missing> {
    match read(s, &marker(action, id)).map_err(|_| Missing::Unavailable)?.as_deref() {
        None => Ok(Choice::ProvenAbsent),
        Some([n]) if (1..=2).contains(n) => Ok(Choice::ChoiceOnly(*n)),
        _ => Err(Missing::Choice),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Joined {
    number: u64,
    identity: B32,
    units: Option<u128>,
    choice: Choice,
}

struct Walk {
    close: Close,
    next: u64,
}

impl Walk {
    fn new(close: Close) -> Self {
        Self { close, next: 1 }
    }

    // A continuation is owned, not borrowed. An error terminates this walk.
    // Caller must discard every partial until an explicit terminal success.
    fn page(
        self,
        s: &State,
        lists: &HeldLists,
        width: usize,
        mut conflict: impl FnMut(B32) -> Option<(View, B32, bool)>,
    ) -> Result<(Self, Vec<Joined>), Missing> {
        if !(1..=CHUNK).contains(&width) {
            return Err(Missing::Bounds);
        }
        self.close.check(s)?;
        if self.next > self.close.last {
            return Err(Missing::Trailing);
        }
        let v = self.close.v;
        let mut next = self.next;
        let mut rows = Vec::with_capacity(width);
        let reference = GroupRef { group_id: v.group, version: 0 };
        while next <= self.close.last && rows.len() < width {
            let id = numbers::id_of(s, KIND, &ZERO32, next).map_err(|_| Missing::Unavailable)?;
            if id == ZERO32
                || numbers::number_of(s, KIND, &ZERO32, &id).map_err(|_| Missing::Unavailable)? != Some(next)
            {
                return Err(Missing::Order);
            }
            let principal: Principal = typed::get(s, &keys::principal(&id)).map_err(|_| Missing::Unavailable)?;
            // Only the active PERSON fixture is covered here.
            if principal.kind != Principal::PERSON || principal.status != Principal::ACTIVE {
                return Err(Missing::Evidence);
            }
            let (position, who, excluded) = conflict(id).ok_or(Missing::Evidence)?;
            if position != v || who != id {
                return Err(Missing::Position);
            }
            let meter = Meter::unlimited();
            let mut reader = Reader::for_principal(id, v.closes, 3700, lists, &meter);
            let member = reader.is_member(s, &reference, false).map_err(|_| Missing::Unavailable)?;
            let cap = reader.cap(s).map_err(|_| Missing::Unavailable)?;
            // Look up a marker even for a departure or a recusal.
            let choice = observed(s, &v.action, &id)?;
            let units = (member && !excluded && cap > 0).then_some(cap);
            rows.push(Joined { number: next, identity: id, units, choice });
            next = next.checked_add(1).ok_or(Missing::Overflow)?;
        }
        Ok((Self { next, ..self }, rows))
    }

    fn end(self) -> Result<(), Missing> {
        if self.next != self.close.last.checked_add(1).ok_or(Missing::Overflow)? {
            return Err(Missing::Incomplete);
        }
        Ok(())
    }
}

fn proofs(v: View) -> BTreeSet<Vec<u8>> {
    let mut keys_used = BTreeSet::from([
        keys::meta(),
        keys::tdh_day(v.completed_cycle.try_into().unwrap()),
        keys::group(&v.group),
        keys::group_def(&v.group, v.group_version),
        keys::number_counter(KIND, &ZERO32),
        at(0xe175, &v.action),
        at(0xe161, &v.action),
    ]);
    for (i, id) in ids().into_iter().enumerate() {
        let address = [11 + i as u8; 20];
        keys_used.extend([
            keys::number_to_id(KIND, &ZERO32, 1 + i as u64),
            keys::id_to_number(KIND, &ZERO32, &id),
            keys::principal(&id),
            keys::address_binding(&address),
            keys::principal_address(&id, &address),
            keys::bound_at(&id, 0),
            marker(&v.action, &id),
        ]);
    }
    keys_used
}

// The supplied conflict evidence is the complete synthetic three-person
// fixture. It authorizes nothing. Unknown identities receive no proof.
fn none_excluded(v: View) -> impl FnMut(B32) -> Option<(View, B32, bool)> {
    move |id| ids().contains(&id).then_some((v, id, false))
}

fn attempt(
    s: &mut State,
    cx: &Cx<'_>,
    digest: &B32,
    id: B32,
    address: [u8; 20],
    choice: u8,
    now: u64,
) -> Result<(), Fail> {
    let header = TxHeader { principal: id, key_id: address_word(&address), ..(*cx.header).clone() };
    let signer = Signer::Wallet { address };
    let block = Block { height: cx.block.height + (now - cx.block.time_ms), time_ms: now };
    let mut tx_id = id;
    tx_id[0] = choice;
    tx_id[1..9].copy_from_slice(&now.to_be_bytes());
    let body = cast(digest, choice);
    let voter = Cx { header: &header, signer: &signer, block: &block, tx_id: &tx_id, ..*cx };
    // One helper only. This observes the synthetic binding-aware path.
    vote(s, &voter, &body)
}

fn loaded(version: u32) -> (State, HeldLists, Close) {
    at_offset(version, 0)
}

fn at_offset(version: u32, delay: u64) -> (State, HeldLists, Close) {
    let [a, b, c] = ids();
    let mut s = fixture();
    let mut lists = HeldLists::new();
    set_day(&mut s, &mut lists, 9, [11, 3, 5]);
    set_group(&mut s, 1, b);
    let p = profile(version);
    // Both wire forms exist. This reference exercises the historical
    // helper only, never ordered transaction dispatch.
    for form in [1, 2] {
        assert!(p.rules.runs(0x1113, form));
        assert!(p.rules.accepts_op(0x1113, form));
    }
    let (_, roster) = setup(5, &p);
    let digest = [193; 32];
    let mut proposal = snapshot(digest, lifecycle::CONSTITUTION);
    {
        let x = &mut proposal.ballot;
        x.candidates = ORDER.to_vec();
        x.mode = 3;
        x.quorum_bps = 500;
        x.voters = vec![(a, 11), (b, 3)];
        x.voters.sort_unstable();
        x.recused.clear();
    }
    context(&p, &roster, |cx| {
        open(&mut s, cx, &proposal).unwrap();
        let prior = s.roots();
        let x = &proposal.ballot;
        let late = attempt(&mut s, cx, &digest, a, [11; 20], 1, x.closes);
        assert!(matches!(late,Err(Fail::Rule(r)) if r.code==0x3120));
        assert_eq!(s.roots(), prior);
        for (i, id) in [a, b].into_iter().enumerate() {
            let wallet = [11 + i as u8; 20];
            let choice = 1 + i as u8;
            attempt(&mut s, cx, &digest, id, wallet, choice, x.opens + delay).unwrap();
        }
    });
    set_day(&mut s, &mut lists, 10, [14, 4, 9]);
    set_group(&mut s, 2, c);
    let x = &proposal.ballot;
    // C now belongs to the group, yet the old opening list still bars C.
    // This remains separate from our recalculation of the final electorate.
    context(&p, &roster, |cx| {
        let prior = s.roots();
        let extra = attempt(&mut s, cx, &digest, c, [13; 20], 1, x.closes - 1);
        assert!(matches!(extra,Err(Fail::Rule(r)) if r.code==0x311f));
        assert_eq!(s.roots(), prior);
    });
    let v = View {
        champion: x.champion,
        kind: proposal.op,
        version: proposal.version,
        action: digest,
        source: proposal.source,
        rules: version,
        opens: x.opens,
        closes: x.closes,
        network: p.network_id,
        proposed: Point { height: 503, transaction: 1, ordinal: 0 },
        close_point: Point { height: 513, transaction: 0, ordinal: 0 },
        ..expect(&s, 2, 23).view
    };
    let close = Close { v, ranked: ORDER, last: 3, quorum: x.quorum_bps, expires: x.expires };
    (s, lists, close)
}

#[test]
fn numbered_join_keeps_the_departed_vote_and_separates_proven_absence() {
    let [a, b, c] = ids();
    for rules in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let (s, lists, close) = loaded(rules);
        let before = s.roots();
        let sparse = s.witness(&proofs(close.v));
        for source in [&s, &sparse] {
            let (walk, mut rows) = Walk::new(close).page(source, &lists, 2, none_excluded(close.v)).unwrap();
            assert_eq!(rows.len(), 2);
            let (walk, last) = walk.page(source, &lists, 2, none_excluded(close.v)).unwrap();
            assert_eq!(last.len(), 1);
            walk.end().unwrap();
            rows.extend(last);
            assert!(rows.windows(2).all(|w| w[0].number + 1 == w[1].number && w[0].identity > w[1].identity));
            let row = |id| rows.iter().find(|r| r.identity == id).copied().unwrap();
            assert_eq!((row(a).units, row(a).choice), (Some(14), Choice::ChoiceOnly(1)));
            assert_eq!((row(b).units, row(b).choice), (None, Choice::ChoiceOnly(2)));
            assert_eq!((row(c).units, row(c).choice), (Some(9), Choice::ProvenAbsent));
            assert_eq!(rows.iter().filter_map(|r| r.units).sum::<u128>(), 23);
            assert_eq!(rows.iter().filter(|r| r.choice != Choice::ProvenAbsent).count(), 2);
        }
        assert_eq!(s.roots(), before);
    }
}

#[test]
fn a_missing_proof_cannot_become_an_abstention_or_exclusion() {
    let (s, lists, close) = loaded(19);
    let v = close.v;
    let [a, b, c] = ids();
    for missing in [
        keys::number_counter(KIND, &ZERO32),
        keys::number_to_id(KIND, &ZERO32, 1),
        keys::number_to_id(KIND, &ZERO32, 2),
        keys::number_to_id(KIND, &ZERO32, 3),
        keys::id_to_number(KIND, &ZERO32, &c),
        keys::principal(&b),
        keys::bound_at(&a, 0),
        keys::group_def(&G, 2),
        keys::tdh_day(10),
        keys::meta(),
        at(0xe175, &v.action),
        at(0xe161, &v.action),
        marker(&v.action, &a),
        marker(&v.action, &b),
    ] {
        let mut named = proofs(v);
        assert!(named.remove(&missing));
        let partial = s.witness(&named);
        assert!(Walk::new(close).page(&partial, &lists, 3, none_excluded(v)).is_err(), "{missing:?}");
    }
    assert!(Walk::new(close).page(&s, &HeldLists::new(), 3, none_excluded(v)).is_err());
    assert!(matches!(
        Walk::new(close).page(&s, &lists, 3, |id| (id != b).then_some((v, id, false))),
        Err(Missing::Evidence)
    ));
    assert!(matches!(
        Walk::new(close).page(&s, &lists, 3, |id| Some((v, if id == a { b } else { id }, false))),
        Err(Missing::Position)
    ));
    let (walk, rows) = Walk::new(close).page(&s, &lists, 3, |id| Some((v, id, id == a))).unwrap();
    walk.end().unwrap();
    let recused = rows.iter().find(|r| r.identity == a).unwrap();
    assert_eq!((recused.units, recused.choice), (None, Choice::ChoiceOnly(1)));
    assert_eq!(rows.iter().filter_map(|r| r.units).sum::<u128>(), 9);
}

#[test]
fn changed_boundaries_or_reordered_rank_cannot_resume_the_walk() {
    let (mut s, mut lists, close) = loaded(20);
    let v = close.v;
    for stale in [
        Close { ranked: [ORDER[1], ORDER[0]], ..close },
        Close { v: View { source: [158; 32], ..v }, ..close },
        Close {
            v: View {
                root: {
                    let mut app = v.root;
                    app[0] ^= 1;
                    app
                },
                ..v
            },
            ..close
        },
        Close {
            v: View {
                registration: {
                    let mut reg = v.registration;
                    reg[0] ^= 1;
                    reg
                },
                ..v
            },
            ..close
        },
        Close { v: View { closes: v.closes + 1, ..v }, ..close },
        Close { v: View { version: v.version + 1, ..v }, ..close },
        Close { v: View { completed_cycle: v.completed_cycle - 1, ..v }, ..close },
        Close { v: View { group_version: 1, ..v }, ..close },
        Close { last: 2, ..close },
        Close { last: 4, ..close },
    ] {
        assert!(Walk::new(stale).page(&s, &lists, 3, none_excluded(stale.v)).is_err());
    }
    for width in [0, CHUNK + 1] {
        assert!(matches!(Walk::new(close).page(&s, &lists, width, none_excluded(v)), Err(Missing::Bounds)));
    }
    let (early, _) = Walk::new(close).page(&s, &lists, 2, none_excluded(v)).unwrap();
    assert_eq!(early.end(), Err(Missing::Incomplete));
    let (started, _) = Walk::new(close).page(&s, &lists, 1, none_excluded(v)).unwrap();
    set_day(&mut s, &mut lists, 11, [5, 7, 15]);
    assert!(matches!(started.page(&s, &lists, 2, none_excluded(v)), Err(Missing::Position)));
}

#[test]
fn different_in_window_acceptance_times_leave_the_same_choice_only_state() {
    for rules in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let (first, _, a) = at_offset(rules, 0);
        let (later, _, b) = at_offset(rules, 1);
        assert!(a.v.opens + 1 < a.v.closes);
        assert_eq!(a.v, b.v);
        assert_eq!(first.roots(), later.roots());
        for (id, want) in ids().into_iter().zip([Choice::ChoiceOnly(1), Choice::ChoiceOnly(2), Choice::ProvenAbsent]) {
            let k = marker(&a.v.action, &id);
            let raw = match want {
                Choice::ProvenAbsent => None,
                Choice::ChoiceOnly(choice) => Some(vec![0xe1, 0x62, 0, 1, choice]),
            };
            assert_eq!(first.get(&k).unwrap(), raw);
            assert_eq!(later.get(&k).unwrap(), raw);
            assert_eq!(observed(&first, &a.v.action, &id), Ok(want));
        }
    }
}

mod late_join;
