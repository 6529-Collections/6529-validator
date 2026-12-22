//! Immutable, bounded exclusion evidence. The four complete source lists
//! are authenticated once against the selected state. Each count row then
//! needs only its own alias links, including for an abstaining identity.
use super::*;
use chain_state::StateView;
use std::sync::Arc;

// The approved route has one recipient, the Champion and up to eight
// runners, and two actors per assignment for live and owed duties.
const LIMITS: [usize; 4] = [1, 9, 128, 128];
const MAX_ALIASES: usize = 8; // 0x061A, also bounds older retained records.

pub(in super::super::super) struct Subjects {
    members: Vec<B32>,
    commitment: B32,
}

impl Subjects {
    fn from_sources(vote: B32, evidence: [B32; 2], classes: [&[B32]; 4]) -> Result<Self, Fail> {
        if vote == ZERO32 || evidence.contains(&ZERO32) {
            return Err(invariant());
        }
        let mut b = b"6529/champion/ordered-exclusions/v1".to_vec();
        b.extend(vote);
        for id in evidence {
            b.extend(id);
        }
        let mut members = Vec::new();
        for (i, col) in classes.iter().enumerate() {
            if col.len() > LIMITS[i] || col.contains(&ZERO32) || col.windows(2).any(|p| p[0] >= p[1]) {
                return Err(invariant());
            }
            b.push([AFFECTED, ROLE, CURRENT, OWED][i]);
            b.push(u8::try_from(col.len()).map_err(|_| invariant())?);
            for id in *col {
                b.extend(id);
                members.push(*id);
            }
        }
        members.sort_unstable();
        members.dedup();
        let commitment = keccak256(&b);
        if commitment == ZERO32 {
            return Err(invariant());
        }
        Ok(Self { members, commitment })
    }

    // All four producers return principal IDs. The reverse index is part
    // of the proven Principal record. During merge stage 7 it already lists
    // the departing account, but network::owner redirects only after MERGED.
    pub(in super::super::super) fn excludes(
        &self,
        s: &dyn StateView,
        who: &B32,
        p: &Principal,
        read_ru: u64,
        meter: &Meter,
    ) -> Result<bool, Fail> {
        if *who == ZERO32 || read_ru == 0 || p.merged_from.len() > MAX_ALIASES {
            return Err(invariant());
        }
        let mut hit = self.members.binary_search(who).is_ok();
        for (i, id) in p.merged_from.iter().enumerate() {
            if *id == ZERO32 || id == who || p.merged_from[..i].contains(id) {
                return Err(invariant());
            }
            meter.add(read_ru)?;
            let old: Principal = typed::get_present(s, &keys::principal(id), "missing merge source")?;
            if !matches!(old.status, Principal::MERGED | Principal::MERGING)
                || old.wallets != 0
                || old.merged_into == ZERO32
                || old.merged_into == *id
                || (old.merged_into != *who && !p.merged_from.contains(&old.merged_into))
            {
                return Err(invariant());
            }
            if old.status == Principal::MERGED && old.merged_into == *who {
                hit |= self.members.binary_search(id).is_ok();
            }
        }
        Ok(hit)
    }
}

pub(in super::super::super) struct Frozen {
    context: B32,
    count: u64,
    root: B32,
    subjects: Subjects,
}

impl Frozen {
    pub(in super::super) fn matches(&self, context: B32, count: u64, root: B32) -> bool {
        (self.context, self.count, self.root) == (context, count, root)
    }

    pub(in super::super) fn subjects(&self) -> &Subjects {
        &self.subjects
    }
}

fn freeze(context: B32, count: u64, subjects: Subjects) -> Result<VerifiedRoles, Fail> {
    if context == ZERO32 || count == 0 {
        return Err(invariant());
    }
    let mut b = b"6529/champion/frozen-exclusions/v1".to_vec();
    b.extend(context);
    b.extend(count.to_be_bytes());
    b.extend(subjects.commitment);
    let commitment = keccak256(&b);
    if commitment == ZERO32 {
        return Err(invariant());
    }
    let mut rows = State::new();
    let key = KeyBuilder::new(PENDING).b32(&context).u8(6).build();
    let mut row = tag(PENDING).to_vec();
    row.extend(commitment);
    rows.set(&key, row).map_err(AccessError::State)?;
    let root = rows.roots().0;
    let frozen = Some(Arc::new(Frozen { context, count, root, subjects }));
    Ok(VerifiedRoles { context, rows, count, commitment, frozen })
}

// The four lists are read independently of any voter or caller. Duties
// includes the explicit empty case, a missing catalogue cannot mean clear.
pub(in super::super::super) fn current(
    s: &dyn StateView,
    d: &Domain,
    at_ms: u64,
    read_ru: u64,
    meter: &Meter,
) -> Result<Subjects, Fail> {
    use super::super::super::product::parties;
    use crate::handlers::champion_governance::authority_history;

    // Party memo, its receipt, current release and both duty pages.
    meter.add(read_ru.checked_mul(5).ok_or_else(invariant)?)?;
    let action = parties(s, d)?;
    if action.affected().len() != 1 || !action.roles().contains(&d.binding.champion) {
        return Err(invariant());
    }
    let duty = authority_history::duties_at(s, &d.network, &d.binding.champion, at_ms)?.ok_or_else(invariant)?;
    Subjects::from_sources(
        digest(d)?,
        [action.evidence(), duty.evidence],
        [action.affected(), action.roles(), &duty.current, &duty.owed],
    )
}

// The commitment is over the complete sets, their independent origins,
// the exact selected roots, both accepted headers and the issued count.
// No row is generated in proportion to the entire numbered population.
pub(in super::super::super) fn issue(
    d: &Domain,
    seal: &snapshot::retained::Seal,
    frame: &snapshot::retained::Frame<'_>,
    meter: &Meter,
) -> Result<VerifiedRoles, Fail> {
    let context = snapshot::retained::context(d, seal, frame, meter)?;
    let state = frame.select(d, seal)?;
    let price = frame.schedule.rules_at(frame.crossing.header.slot).ok_or_else(invariant)?.prices().read();
    meter.add(price)?;
    let count = counter_end(state)?.checked_sub(1).ok_or_else(invariant)?;
    freeze(context, count, current(state, d, d.binding.closes, price, meter)?)
}

#[cfg(test)]
pub(in super::super::super) fn sample(context: B32, vote: B32, who: B32, recused: bool) -> VerifiedRoles {
    let owed = [who];
    let subjects = Subjects::from_sources(
        vote,
        [[12; 32], [13; 32]],
        [&[[11; 32]], &[[10; 32]], &[], if recused { &owed } else { &[] }],
    )
    .unwrap();
    freeze(context, 1, subjects).unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: B32 = [1; 32];
    const B: B32 = [2; 32];
    const C: B32 = [3; 32];
    const D: B32 = [4; 32];
    const E: B32 = [5; 32];
    const VOTE: B32 = [6; 32];

    fn sources(cols: [&[B32]; 4]) -> Result<Subjects, Fail> {
        Subjects::from_sources(VOTE, [[7; 32], [8; 32]], cols)
    }

    #[test]
    fn release_through_discharge_honors_prior_role_after_service_ends() {
        use crate::handlers::champion_governance::authority_history as duty;
        use crate::typed::ChampionRelease;
        let mut s = State::new();
        let net = [44; 32];
        let release = ChampionRelease { slot: 5, time_ms: 20 };
        typed::put(&mut s, &keys::champion_release(&C), &release).unwrap();
        assert!(duty::duties_at(&s, &net, &C, 20).unwrap().is_none());
        duty::release(&mut s, &net, &C, &release).unwrap();
        assert!(duty::release(&mut s, &net, &C, &release).is_err());
        let cast = |state: &State| {
            let roles = duty::duties_at(state, &net, &C, 33).unwrap().unwrap();
            Subjects::from_sources(VOTE, [E, roles.evidence], [&[D], &[C], &roles.current, &roles.owed]).unwrap()
        };
        let clean = cast(&s);
        assert!(!clean.members.contains(&A));
        duty::admit_all(&mut s, &net, &C, &VOTE, &[(A, ZERO32)], 21).unwrap();
        assert!(duty::admit_all(&mut s, &net, &C, &VOTE, &[(B, ZERO32)], 22).is_err());
        let active = cast(&s);
        assert!(active.members.contains(&A));
        assert!(!active.members.contains(&ZERO32));
        let committed = s.fork();
        duty::end(&mut s, &net, &C, &VOTE, &A).unwrap();
        let ended = cast(&s);
        assert!(ended.members.contains(&A));
        assert_ne!(ended.commitment, active.commitment);
        assert!(duty::end(&mut s, &net, &C, &VOTE, &A).is_err());
        duty::discharge(&mut s, &net, &C, &VOTE).unwrap();
        assert!(!cast(&s).members.contains(&A));
        assert!(duty::discharge(&mut s, &net, &C, &VOTE).is_err());
        let mut payable = committed.fork();
        duty::winner(&mut payable, &net, &C, &VOTE, 34).unwrap();
        let before = payable.roots();
        assert!(cast(&payable).members.contains(&A));
        // Across a missed slot the parent can still contain the winner.
        // Duties expire according to the original close, not the time
        // of that parent or the time a delayed count is purchased.
        for (at, excluded) in [(33, true), (34, false), (39, false), (33, true)] {
            let live = duty::duties_at(&payable, &net, &C, at).unwrap().unwrap();
            assert_eq!(live.current.contains(&A), excluded);
            assert_eq!(live.owed.contains(&A), excluded);
        }
        assert_eq!(payable.roots(), before);
        assert_eq!(cast(&committed).commitment, active.commitment);
        assert!(cast(&committed).members.contains(&A));
    }

    #[test]
    fn all_four_columns_are_bound_and_only_valid_source_lists_can_clear() {
        let sets = sources([&[A], &[B], &[C], &[D]]).unwrap();
        let p = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() };
        let s = State::new();
        for id in [A, B, C, D, E] {
            assert_eq!(sets.excludes(&s, &id, &p, 3700, &Meter::unlimited()), Ok(id != E));
        }
        let other = sources([&[A], &[B], &[D], &[C]]).unwrap();
        assert_ne!(sets.commitment, other.commitment);
        let overlap = sources([&[A], &[A], &[A], &[A]]).unwrap();
        assert_eq!(overlap.members, vec![A]);
        assert!(sources([&[A, A], &[], &[], &[]]).is_err());
        assert!(sources([&[], &[B, A], &[], &[]]).is_err());
        assert!(sources([&[], &[], &[ZERO32], &[]]).is_err());
        assert!(Subjects::from_sources(VOTE, [A, ZERO32], [&[], &[], &[], &[]]).is_err());
        for (i, cap) in LIMITS.iter().copied().enumerate() {
            let ids: Vec<_> = (1..=(cap + 1)).map(|n| [n as u8; 32]).collect();
            let mut lists: [&[B32]; 4] = [&[]; 4];
            lists[i] = &ids[..cap];
            assert!(sources(lists).is_ok());
            lists[i] = &ids;
            assert!(sources(lists).is_err());
        }
        let f = freeze(C, 400, sets).unwrap();
        let g = freeze(C, 400, other).unwrap();
        assert_eq!(f.count(), 400);
        assert_eq!(f.rows().len(), (1, 0));
        let v = f.frozen.as_ref().unwrap();
        assert!(v.matches(C, 400, f.root()));
        assert!(!v.matches(B, 400, f.root()));
        assert!(!v.matches(C, 399, f.root()));
        assert!(!v.matches(C, 400, g.root()));
    }

    #[test]
    fn ownership_tracks_only_completed_merges_at_the_selected_cut() {
        let mut before = State::new();
        let mut p = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            merged_from: vec![A],
            ..Default::default()
        };
        let mut alias =
            Principal { kind: Principal::PERSON, status: Principal::MERGING, merged_into: B, ..Default::default() };
        let duties = sources([&[], &[], &[], &[A]]).unwrap();
        let m = Meter::unlimited();
        assert!(duties.excludes(&before, &B, &p, 3700, &m).is_err());
        typed::put(&mut before, &keys::principal(&A), &alias).unwrap();
        let mut after = before.fork();
        alias.status = Principal::MERGED;
        typed::put(&mut after, &keys::principal(&A), &alias).unwrap();
        for (state, allowed) in [(&before, false), (&after, true), (&before, false)] {
            assert_eq!(duties.excludes(state, &B, &p, 3700, &m), Ok(allowed));
            assert_eq!(crate::handlers::network::owner(state, &A).unwrap() == B, allowed);
        }
        assert!(duties.excludes(&after, &B, &p, 3700, &Meter::new(1, 0, 0)).is_err());
        p.merged_from.push(A);
        assert!(duties.excludes(&after, &B, &p, 3700, &m).is_err());
        p.merged_from = vec![C; 9];
        assert!(duties.excludes(&after, &B, &p, 3700, &m).is_err());
    }
}
