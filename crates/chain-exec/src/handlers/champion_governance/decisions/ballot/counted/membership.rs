//! Read a vote from one authenticated close. The caller verifies the branch,
//! schedule, selector, policy and role evidence before it supplies the cut.
//! A volunteer can name that cut but cannot supply a different one.
use super::*;
use crate::{
    error::ExecError,
    meter::Meter,
    ratings::cap::CAP_WALLET_WORK,
    tdh::{self, HeldLists},
    typed::{Group, GroupDef},
    waves::Reader,
};
use chain_state::{State, StateView};
use chain_tx::wave_ops::{group, GroupRef};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Direction {
    Parent,
    BeforeTransactions,
}

// The terms digest covers the action's registered group, role rules, selector
// and profile. Bind these class exclusions at opening as part of Domain.policy.
// A false bit is not permission to count a class we do not yet support.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ClosePolicy {
    pub(super) terms: B32,
    pub(super) exclude_shared: bool,
    pub(super) exclude_champions: bool,
}

impl ClosePolicy {
    pub(super) fn commitment(&self) -> B32 {
        let mut b = b"6529/champion/tdh-close-policy/v1".to_vec();
        b.extend(self.terms);
        b.push(u8::from(self.exclude_shared));
        b.push(u8::from(self.exclude_champions));
        keccak256(&b)
    }

    // Only resolve classes proven by the frozen record and the action's
    // explicit close policy. Admission to cast is a separate question.
    pub(super) fn class_excluded(&self, who: &B32, p: &Principal, storage: bool) -> Result<bool, Fail> {
        use crate::handlers::champion_governance::storage_key::DAEMON;
        use chain_tx::champions::{PRINCIPAL_CHAMPION, PRINCIPAL_FOUNDER};
        let active_unmerged = p.status == Principal::ACTIVE && p.merged_into == ZERO32 && p.merged_from.is_empty();
        match (p.kind, p.flags) {
            (Principal::PERSON, 0 | PRINCIPAL_FOUNDER) => match p.status {
                Principal::ACTIVE if p.merged_into == ZERO32 => Ok(false),
                Principal::HELD if p.merged_into == ZERO32 => Ok(true),
                // A departing identity's wallets move before it enters MERGING.
                Principal::MERGING | Principal::MERGED
                    if p.wallets == 0 && p.merged_into != ZERO32 && p.merged_into != *who =>
                {
                    Ok(true)
                }
                _ => Err(invariant()),
            },
            (kind, PRINCIPAL_CHAMPION)
                if (kind == Principal::PERSON || (storage && kind == DAEMON))
                    && self.exclude_champions
                    && active_unmerged
                    && p.wallets == 1 =>
            {
                Ok(true)
            }
            (Principal::SHARED, 0) if self.exclude_shared && active_unmerged => Ok(true),
            _ => Err(invariant()),
        }
    }
}

// The price of a row includes sixteen clauses and at most two inline
// lists of sixteen members. Larger imported lists use direct GroupMember
// lookups. They never require a scan of the stored list.
pub(super) fn bounded_group(def: &GroupDef) -> bool {
    let inline = |len: usize, stored: u32| len <= group::MAX_INLINE && (stored == 0 || len == 0);
    matches!(def.predicate_mode, group::LIST_ONLY | group::ALL_CLAUSES)
        && def.clauses.len() <= group::MAX_INLINE
        && inline(def.includes.len(), def.stored_includes)
        && inline(def.excludes.len(), def.stored_excludes)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Proof {
    pub(super) policy: ClosePolicy,
    pub(super) network: B32,
    pub(super) profile: B32,
    pub(super) rules: u32,
    pub(super) read_ru: u64,
    pub(super) vote: B32,
    pub(super) parent: B32,
    pub(super) parent_height: u64,
    pub(super) parent_ms: u64,
    pub(super) crossing_height: u64,
    pub(super) crossing_ms: u64,
    pub(super) direction: Direction,
    pub(super) closes: u64,
    pub(super) app: B32,
    pub(super) registration: B32,
    pub(super) group: B32,
    pub(super) version: u32,
    pub(super) day: u32,
    pub(super) wallet_root: B32,
    pub(super) wallet_count: u32,
    pub(super) conflicts: B32,
}

impl Proof {
    // Fixed-width fields. The vote digest includes the signed terms, ranking,
    // policy and funded plan. Conflict keys use the context before the last
    // root is added, so a leaf never needs its own tree's root.
    pub(super) fn context(&self) -> B32 {
        let mut b = b"6529/champion/tdh-close/v2".to_vec();
        for id in [
            self.network,
            self.profile,
            self.policy.commitment(),
            self.vote,
            self.parent,
            self.app,
            self.registration,
            self.group,
            self.wallet_root,
        ] {
            b.extend(id);
        }
        for n in [self.rules, self.version, self.day, self.wallet_count] {
            b.extend(n.to_be_bytes());
        }
        for n in [self.read_ru, self.parent_height, self.parent_ms, self.crossing_height, self.crossing_ms, self.closes]
        {
            b.extend(n.to_be_bytes());
        }
        b.push(match self.direction {
            Direction::Parent => 1,
            Direction::BeforeTransactions => 2,
        });
        keccak256(&b)
    }

    pub(super) fn commitment(&self) -> B32 {
        let mut b = b"6529/champion/tdh-cut/v2".to_vec();
        b.extend(self.context());
        b.extend(self.conflicts);
        keccak256(&b)
    }

    fn check(&self, domain: &Domain, trusted_cut: &B32, state: &State, lists: &HeldLists) -> Result<(), Fail> {
        if *trusted_cut == ZERO32
            || self.commitment() != *trusted_cut
            || self.network != domain.network
            || self.policy.terms == ZERO32
            || self.policy.commitment() != domain.policy
            || self.vote != digest(domain)?
            || self.profile == ZERO32
            || !matches!(chain_tx::rules::joint_version(self.rules), 19 | 20)
            || self.read_ru == 0
            || self.parent == ZERO32
            || self.parent_height.checked_add(1) != Some(self.crossing_height)
            || self.closes != domain.binding.closes
            || !(domain.binding.opens..self.closes).contains(&self.parent_ms)
            || self.crossing_ms < self.closes
            || state.roots() != (self.app, self.registration)
            || self.group == ZERO32
            || self.version == 0
        {
            return Err(invariant());
        }
        let height = match self.direction {
            Direction::Parent => self.parent_height,
            Direction::BeforeTransactions => self.crossing_height,
        };
        let group: Group = typed::get_present(state, &keys::group(&self.group), "missing close group")?;
        let def: GroupDef =
            typed::get_present(state, &keys::group_def(&self.group, self.version), "missing close group definition")?;
        // A later GROUP_REPLACE changes the active head, never the
        // definition selected by the opening. Evaluate that revision on
        // the frozen facts, retaining all registration and close checks.
        if group.version < self.version
            || group.active_from > self.closes
            || def.activation_height > height
            || !bounded_group(&def)
        {
            return Err(invariant());
        }
        let current = tdh::current_day(state)?.ok_or(ExecError::Input("no applied TDH day at close"))?;
        let held = lists.roots(self.day).ok_or(ExecError::Input("missing TDH list at close"))?;
        let expected = (self.day, self.wallet_root, self.wallet_count);
        if (current.day, current.wallet_root, current.wallet_count) != expected
            || (held.day, held.wallet_root, held.wallet_count) != expected
        {
            return Err(ExecError::Input("the wallet list does not match the vote close").into());
        }
        Ok(())
    }
}

// The dense audit format stores one explicit answer for every issued
// principal. Active votes use four complete, bounded membership lists.
pub(super) fn conflict_key(context: &B32, who: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(context).u8(5).b32(who).build()
}

pub(super) struct Membership<'a> {
    ledger: Ledger<'a>,
    state: &'a State,
    lists: &'a HeldLists,
    conflicts: &'a State,
    frozen: Option<&'a roles::accepted::Frozen>,
    storage: bool,
    context: B32,
    cut: B32,
    group: GroupRef,
    policy: ClosePolicy,
    read_ru: u64,
    setup_ru: u64,
    meter: &'a Meter,
}

impl<'a> Membership<'a> {
    #[cfg(test)]
    pub(super) fn new(
        domain: &'a Domain,
        trusted_cut: &B32,
        proof: Proof,
        state: &'a State,
        lists: &'a HeldLists,
        conflicts: &'a State,
        meter: &'a Meter,
    ) -> Result<Self, Fail> {
        Self::with_roles(domain, trusted_cut, proof, state, lists, (conflicts, None, false), meter)
    }

    fn with_roles(
        domain: &'a Domain,
        trusted_cut: &B32,
        proof: Proof,
        state: &'a State,
        lists: &'a HeldLists,
        (conflicts, frozen, storage): (&'a State, Option<&'a roles::accepted::Frozen>, bool),
        meter: &'a Meter,
    ) -> Result<Self, Fail> {
        // Group, definition, Meta, TDH day, number counter, binding and vote counter.
        let setup_ru = proof.read_ru.checked_mul(7).ok_or_else(invariant)?;
        meter.add(setup_ru)?;
        proof.check(domain, trusted_cut, state, lists)?;
        let ledger = Ledger::on(state, domain, &proof.vote)?;
        let count = ledger.counts().0;
        let valid = match frozen {
            Some(f) => conflicts.len() == (1, 0) && f.matches(proof.context(), count, proof.conflicts),
            None => conflicts.len() == (count, 0),
        };
        if conflicts.roots().0 != proof.conflicts || !valid {
            return Err(invariant());
        }
        Ok(Self {
            ledger,
            state,
            lists,
            conflicts,
            frozen,
            storage,
            context: proof.context(),
            cut: *trusted_cut,
            group: GroupRef { group_id: proof.group, version: proof.version },
            policy: proof.policy,
            read_ru: proof.read_ru,
            setup_ru,
            meter,
        })
    }

    pub(super) fn meter(&self) -> &Meter {
        self.meter
    }

    pub(super) fn setup_ru(&self) -> u64 {
        self.setup_ru
    }

    pub(super) fn ledger(&self) -> &Ledger<'a> {
        &self.ledger
    }

    pub(super) fn cut(&self) -> B32 {
        self.cut
    }

    fn excluded(&self, who: &B32) -> Result<bool, Fail> {
        let raw = self
            .conflicts
            .get(&conflict_key(&self.context, who))
            .map_err(AccessError::State)?
            .ok_or(ExecError::Input("missing conflict evidence at close"))?;
        if raw.len() != 5 || raw[..4] != tag(PENDING) || raw[4] > 1 {
            return Err(invariant());
        }
        Ok(raw[4] == 1)
    }

    pub(super) fn weight(&self, ledger: &Ledger<'_>, cut: &B32, who: &B32) -> Result<Option<u128>, Fail> {
        // Compare the concrete ledger, not trait object addresses or vtables.
        if !std::ptr::eq(ledger, self.ledger()) || *cut != self.cut || *who == ZERO32 {
            return Err(invariant());
        }
        let view = self.state;
        // Both number directions, conflict, principal twice (also inside Reader::wallets), Meta and the TDH day.
        self.meter.add(self.read_ru.checked_mul(7).ok_or_else(invariant)?)?;
        issued(view, who, ledger.end).map_err(|e| match e {
            Fail::Rule(_) => invariant(),
            other => other,
        })?;
        let p: Principal = typed::get_present(view, &keys::principal(who), "missing numbered identity")?;
        if u64::from(p.wallets) > crate::work::MAX_WALLETS_CEILING {
            return Err(invariant());
        }
        let class_excluded = self.policy.class_excluded(who, &p, self.storage)?;
        let excluded = match self.frozen {
            Some(f) => f.subjects().excludes(view, who, &p, self.read_ru, self.meter)?,
            None => self.excluded(who)?,
        };
        // Keep validating conflicts, bindings, group and TDH for excluded rows.
        // The caller tallies the original marker independently of this weight.
        let mut reader =
            Reader::for_principal(*who, ledger.domain().binding.closes, self.read_ru, self.lists, self.meter);
        let wallets = reader.wallets(view)?;
        for (index, wallet) in wallets.iter().enumerate() {
            self.meter.add(self.read_ru)?;
            self.meter.add(CAP_WALLET_WORK)?;
            if wallets[..index].contains(wallet) || crate::money::bound_to(view, wallet)? != Some(*who) {
                return Err(invariant());
            }
        }
        let member = reader.is_member(view, &self.group, false)?;
        let weight = reader.cap(view)?;
        Ok((!class_excluded && member && !excluded && weight > 0).then_some(weight))
    }
}

pub(super) mod snapshot;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        tdh::TdhLeaf,
        typed::{AddressBinding, BoundAt, Meta},
    };
    use chain_tx::wave_ops::{origin, Member};

    const A: B32 = [11; 32];
    const B: B32 = [12; 32];
    const C: B32 = [13; 32];
    const G: B32 = [14; 32];

    struct Fixture {
        domain: Domain,
        proof: Proof,
        state: State,
        conflicts: State,
        lists: HeldLists,
        meter: Meter,
    }

    fn definition(state: &mut State, version: u32, excluded: B32) {
        let group = Group { version, controller: A, visibility: 1, active_from: 10, origin: origin::NATIVE };
        let def = GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            excludes: vec![Member { kind: group::PRINCIPAL, value: excluded }],
            ..Default::default()
        };
        typed::put(state, &keys::group(&G), &group).unwrap();
        typed::put(state, &keys::group_def(&G, version), &def).unwrap();
    }

    fn conflict_value(excluded: u8) -> Vec<u8> {
        let mut b = tag(PENDING).to_vec();
        b.push(excluded);
        b
    }

    impl Fixture {
        fn new() -> Self {
            Self::with_policy(ClosePolicy { terms: [3; 32], exclude_shared: false, exclude_champions: false })
        }

        fn with_policy(policy: ClosePolicy) -> Self {
            let domain = Domain {
                network: [1; 32],
                action: [2; 32],
                policy: policy.commitment(),
                plan: [4; 32],
                kind: 1,
                mode: 3,
                quorum_bps: 500,
                ranked: vec![[7; 32], [6; 32]],
                binding: Binding {
                    champion: [8; 32],
                    version: 1,
                    source: [9; 32],
                    op: lifecycle::ACT,
                    opens: 10,
                    closes: 20,
                    expires: 50,
                },
            };
            let vote = digest(&domain).unwrap();
            let mut state = State::new();
            let mut leaves = Vec::new();
            for id in [A, B, C] {
                let address = [id[0]; 20];
                let principal = Principal {
                    kind: Principal::PERSON,
                    status: Principal::ACTIVE,
                    anchor: address,
                    wallets: 1,
                    created_height: 1,
                    ..Default::default()
                };
                typed::put(&mut state, &keys::principal(&id), &principal).unwrap();
                typed::put(&mut state, &keys::bound_at(&id, 0), &BoundAt { address }).unwrap();
                let binding =
                    AddressBinding { principal_id: id, via: crate::membership::VIA_IMPORTED, ..Default::default() };
                typed::put(&mut state, &keys::address_binding(&address), &binding).unwrap();
                numbers::assign(&mut state, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
                // A and B each hold half of a cluster with 20 TDH.
                leaves.push(TdhLeaf {
                    wallet: address,
                    cid: if id == C { C } else { A },
                    identity_tdh: if id == C { 30 } else { 20 },
                    wallet_tdh: if id == C { 30 } else { 15 },
                    wallet_count: if id == C { 1 } else { 2 },
                });
            }
            let mut lists = HeldLists::new();
            lists.insert(9, leaves, vec![]).unwrap();
            let day = lists.roots(9).unwrap();
            typed::put(&mut state, &keys::tdh_day(9), &day.tdh_day()).unwrap();
            typed::put(&mut state, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
            definition(&mut state, 1, B);
            write(&mut state, &key(&vote), &domain.binding.bytes()).unwrap();
            let counter = Counter { options: 2, count: 1, digest: vote };
            state.set(&pending(&vote), counter.bytes().to_vec()).unwrap();
            let cast = Marker::checked(2, 19, &domain).unwrap();
            state.set(&voted(&vote, &B), cast.bytes().to_vec()).unwrap();
            let proof = Proof {
                policy,
                network: domain.network,
                profile: [15; 32],
                rules: 19,
                read_ru: 3700,
                vote,
                parent: [16; 32],
                parent_height: 10,
                parent_ms: 19,
                crossing_height: 11,
                crossing_ms: 21,
                direction: Direction::Parent,
                closes: 20,
                app: ZERO32,
                registration: ZERO32,
                group: G,
                version: 1,
                day: day.day,
                wallet_root: day.wallet_root,
                wallet_count: day.wallet_count,
                conflicts: ZERO32,
            };
            let mut f = Self { domain, proof, state, conflicts: State::new(), lists, meter: Meter::unlimited() };
            f.seal();
            f
        }

        // Only the test fixture can stand in for the authority over the cut.
        fn seal(&mut self) {
            (self.proof.app, self.proof.registration) = self.state.roots();
            self.conflicts = State::new();
            for id in [A, B, C] {
                let k = conflict_key(&self.proof.context(), &id);
                self.conflicts.set(&k, conflict_value(u8::from(id == C))).unwrap();
            }
            self.proof.conflicts = self.conflicts.roots().0;
        }

        fn open(&self, cut: &B32) -> Result<Membership<'_>, Fail> {
            Membership::new(&self.domain, cut, self.proof, &self.state, &self.lists, &self.conflicts, &self.meter)
        }

        fn weight(&self, who: &B32) -> Result<Option<u128>, Fail> {
            let m = self.open(&self.proof.commitment())?;
            m.weight(m.ledger(), &m.cut(), who)
        }
    }

    #[test]
    fn at_close_both_voters_and_abstainers_use_the_same_group_cap_and_recusal() {
        let f = Fixture::new();
        let before = f.state.roots();
        assert_eq!(f.weight(&A), Ok(Some(10)));
        assert_eq!(f.weight(&B), Ok(None));
        assert_eq!(f.weight(&C), Ok(None));
        let m = f.open(&f.proof.commitment()).unwrap();
        assert_eq!(m.ledger().counts(), (3, 1));
        assert_eq!(m.ledger().row(2).unwrap().1.unwrap().choice, 2);
        assert_eq!(f.state.roots(), before);
        assert!(f.meter.op_work() > 0);
    }

    #[test]
    fn real_rows_feed_the_weighted_tally_in_number_order() {
        use super::super::tally::Tally;
        fn finish(f: &Fixture) -> (Option<B32>, bool) {
            let m = f.open(&f.proof.commitment()).unwrap();
            let l = m.ledger();
            let (issued, distinct) = l.counts();
            let mut tally = Tally::new(&f.domain).unwrap();
            for n in 1..=issued {
                let (who, marker) = l.row(n).unwrap();
                let weight = m.weight(l, &m.cut(), &who).unwrap();
                tally.include(&f.domain, n, who, weight, marker).unwrap();
            }
            (tally.finish(&f.domain, issued, distinct).unwrap(), tally.empty())
        }

        let mut f = Fixture::new();
        // A abstains. B's second choice is recorded, but the group excludes B.
        assert_eq!(finish(&f), (Some(f.domain.ranked[0]), false));
        definition(&mut f.state, 2, A);
        f.proof.version = 2;
        f.seal();
        assert_eq!(finish(&f), (Some(f.domain.ranked[1]), false));
        let k = conflict_key(&f.proof.context(), &B);
        f.conflicts.set(&k, conflict_value(1)).unwrap();
        f.proof.conflicts = f.conflicts.roots().0;
        assert_eq!(finish(&f), (None, true));
    }

    const CLASSES: ClosePolicy = ClosePolicy { terms: [3; 32], exclude_shared: true, exclude_champions: true };

    fn classify(f: &mut Fixture, id: B32, kind: u8, status: u8, flags: u8) {
        let k = keys::principal(&id);
        let mut p: Principal = typed::get(&f.state, &k).unwrap();
        p.kind = kind;
        p.status = status;
        p.flags = flags;
        typed::put(&mut f.state, &k, &p).unwrap();
        f.seal();
    }

    #[test]
    fn dense_replay_preserves_an_excluded_ballot_and_an_excluded_abstainer() {
        use super::super::tally::Tally;
        use chain_tx::champions::{PRINCIPAL_CHAMPION, PRINCIPAL_FOUNDER};

        let mut f = Fixture::with_policy(CLASSES);
        // No inline exclusion of these three. Founder A abstains, B cast
        // choice 2 before becoming a champion and C is a shared account.
        definition(&mut f.state, 1, G);
        classify(&mut f, A, Principal::PERSON, Principal::ACTIVE, PRINCIPAL_FOUNDER);
        classify(&mut f, B, Principal::PERSON, Principal::ACTIVE, PRINCIPAL_CHAMPION);
        classify(&mut f, C, Principal::SHARED, Principal::ACTIVE, 0);
        let context = f.proof.context();
        f.conflicts.set(&conflict_key(&context, &C), conflict_value(0)).unwrap();
        f.proof.conflicts = f.conflicts.roots().0;
        let cut = f.proof.commitment();
        let before = (f.state.roots(), f.conflicts.roots());
        for _ in 0..2 {
            let m = f.open(&cut).unwrap();
            let l = m.ledger();
            let mut tally = Tally::new(&f.domain).unwrap();
            assert_eq!(l.counts(), (3, 1));
            for (n, id, units) in [(1, A, Some(10)), (2, B, None), (3, C, None)] {
                let (who, mark) = l.row(n).unwrap();
                assert_eq!(who, id);
                let weight = m.weight(l, &cut, &who).unwrap();
                assert_eq!(weight, units);
                assert_eq!(mark, (n == 2).then_some(Marker { choice: 2, accepted_ms: 19 }));
                tally.include(&f.domain, n, who, weight, mark).unwrap();
            }
            assert_eq!(tally.finish(&f.domain, 3, 1), Ok(Some(f.domain.ranked[0])));
            assert!(!tally.empty());
            assert!(tally.finish(&f.domain, 3, 0).is_err());
            assert_eq!((f.state.roots(), f.conflicts.roots()), before);
        }

        // Neither kind is a shortcut around an omitted role proof, including
        // when the root and the other two witnesses are valid.
        let complete = f.conflicts.fork();
        for id in [B, C] {
            let visible =
                [A, B, C].into_iter().filter(|who| *who != id).map(|who| conflict_key(&context, &who)).collect();
            f.conflicts = complete.witness(&visible);
            assert_eq!(f.proof.commitment(), cut);
            assert_eq!(f.weight(&A), Ok(Some(10)));
            assert!(matches!(f.weight(&id), Err(Fail::Stop(_))));
        }
    }

    #[test]
    fn a_storage_champion_still_needs_the_exclusion_and_all_close_evidence() {
        use chain_tx::champions::PRINCIPAL_CHAMPION;
        let mut f = Fixture::with_policy(CLASSES);
        classify(&mut f, A, 5, Principal::ACTIVE, PRINCIPAL_CHAMPION);
        // An old profile cannot interpret the new principal kind.
        assert!(matches!(f.weight(&A), Err(Fail::Stop(_))));
        let weight = |f: &Fixture| {
            let cut = f.proof.commitment();
            let view = Membership::with_roles(
                &f.domain,
                &cut,
                f.proof,
                &f.state,
                &f.lists,
                (&f.conflicts, None, true),
                &f.meter,
            )?;
            view.weight(view.ledger(), &cut, &A)
        };
        assert_eq!(weight(&f), Ok(None));
        classify(&mut f, A, 5, Principal::ACTIVE, 0);
        assert!(weight(&f).is_err());
        classify(&mut f, A, 5, Principal::ACTIVE, PRINCIPAL_CHAMPION);
        f.state.delete(&keys::address_binding(&[11; 20])).unwrap();
        f.seal();
        assert!(weight(&f).is_err());
        let mut no = Fixture::with_policy(ClosePolicy { exclude_champions: false, ..CLASSES });
        classify(&mut no, A, 5, Principal::ACTIVE, PRINCIPAL_CHAMPION);
        assert!(weight(&no).is_err());
    }

    #[test]
    fn each_exclusion_needs_the_matching_policy_at_open_and_at_close() {
        use chain_tx::champions::PRINCIPAL_CHAMPION;
        for (kind, flags, other_only) in [
            (Principal::PERSON, PRINCIPAL_CHAMPION, ClosePolicy { exclude_champions: false, ..CLASSES }),
            (Principal::SHARED, 0, ClosePolicy { exclude_shared: false, ..CLASSES }),
        ] {
            let mut f = Fixture::with_policy(other_only);
            classify(&mut f, A, kind, Principal::ACTIVE, flags);
            assert!(matches!(f.weight(&A), Err(Fail::Stop(_))));
            let cut = f.proof.commitment();
            f.proof.policy = CLASSES;
            f.seal();
            assert_ne!(f.proof.commitment(), cut);
            assert!(f.open(&cut).is_err());
            // Even a freshly sealed cut cannot enlarge the registered exclusions.
            assert!(f.open(&f.proof.commitment()).is_err());
            let mut removed = Fixture::with_policy(CLASSES);
            removed.proof.policy = other_only;
            removed.seal();
            assert!(removed.open(&removed.proof.commitment()).is_err());
        }
        let f = Fixture::with_policy(ClosePolicy { terms: ZERO32, ..CLASSES });
        assert!(f.open(&f.proof.commitment()).is_err());
    }

    #[test]
    fn unknown_or_contradictory_rows_stop_even_with_explicit_exclusions() {
        use chain_tx::champions::{PRINCIPAL_CHAMPION, PRINCIPAL_FOUNDER};
        for (kind, status, flags) in [
            (0, Principal::ACTIVE, 0),
            (5, Principal::ACTIVE, 0),
            (Principal::PERSON, 0, 0),
            (Principal::SHARED, Principal::MERGED, 0),
            (Principal::SHARED, Principal::ACTIVE, PRINCIPAL_CHAMPION),
            (Principal::SHARED, Principal::ACTIVE, PRINCIPAL_FOUNDER),
            (Principal::PERSON, Principal::HELD, PRINCIPAL_CHAMPION),
            (Principal::PERSON, Principal::ACTIVE, PRINCIPAL_CHAMPION | PRINCIPAL_FOUNDER),
        ] {
            let mut f = Fixture::with_policy(CLASSES);
            classify(&mut f, C, kind, status, flags);
            assert!(matches!(f.weight(&C), Err(Fail::Stop(_))));
        }
        let mut f = Fixture::with_policy(CLASSES);
        classify(&mut f, A, Principal::PERSON, Principal::ACTIVE, PRINCIPAL_CHAMPION);
        let old = f.proof.commitment();
        f.state.delete(&keys::address_binding(&[11; 20])).unwrap();
        f.seal();
        assert!(f.open(&old).is_err());
        assert!(matches!(f.weight(&A), Err(Fail::Stop(_))));
        f.state.delete(&keys::principal(&A)).unwrap();
        f.seal();
        assert!(matches!(f.weight(&A), Err(Fail::Stop(_))));
    }

    #[test]
    fn close_day_controls_both_predicate_and_weight() {
        let mut f = Fixture::new();
        let cut = f.proof.commitment();
        f.lists.insert(10, vec![], vec![]).unwrap();
        let m = f.open(&cut).unwrap();
        assert!(std::ptr::eq(m.meter(), &f.meter));
        assert_eq!(m.setup_ru(), 7 * f.proof.read_ru);
        assert_eq!(m.meter().op_work(), m.setup_ru());
        assert_eq!(m.weight(m.ledger(), &cut, &A), Ok(Some(10)));
        // Per identity plus one bound address, its reverse binding and the group definition.
        assert_eq!(m.meter().op_work(), m.setup_ru() + 10 * f.proof.read_ru + CAP_WALLET_WORK);
        let def = GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            clauses: vec![chain_tx::wave_ops::Clause {
                metric: group::TDH,
                category: ZERO32,
                rater: ZERO32,
                min: 11,
                max: 50,
            }],
            ..Default::default()
        };
        typed::put(&mut f.state, &keys::group_def(&G, 1), &def).unwrap();
        f.seal();
        assert_eq!(f.weight(&A), Ok(None));
        definition(&mut f.state, 1, B);
        let day = f.lists.roots(10).unwrap();
        typed::put(&mut f.state, &keys::tdh_day(10), &day.tdh_day()).unwrap();
        typed::put(&mut f.state, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
        f.seal();
        assert!(f.weight(&A).is_err());
        f.proof.day = 10;
        f.proof.wallet_count = day.wallet_count;
        f.proof.wallet_root = day.wallet_root;
        f.seal();
        assert!(f.open(&cut).is_err());
        assert_eq!(f.weight(&A), Ok(None));
    }

    #[test]
    fn neither_later_head_nor_another_ledger_can_supply_the_rows() {
        let mut f = Fixture::new();
        let old = f.proof.commitment();
        let m = f.open(&old).unwrap();
        let other = Ledger::on(&f.state, &f.domain, &f.proof.vote).unwrap();
        assert!(m.weight(&other, &old, &A).is_err());
        assert!(m.weight(m.ledger(), &ZERO32, &A).is_err());
        let mut later = f.state.fork();
        definition(&mut later, 2, A);
        let ledger = Ledger::on(&later, &f.domain, &f.proof.vote).unwrap();
        assert!(m.weight(&ledger, &old, &A).is_err());
        assert_eq!(m.weight(m.ledger(), &old, &A), Ok(Some(10)));
        f.state = later;
        assert!(f.open(&old).is_err());
        f.seal();
        // Re-authenticating the real later state preserves the pinned
        // version's electorate. The old state commitment still fails.
        assert!(f.open(&old).is_err());
        assert_eq!(f.weight(&A), Ok(Some(10)));
        assert_eq!(f.weight(&B), Ok(None));
        f.proof.version = 3;
        f.seal();
        assert!(f.open(&f.proof.commitment()).is_err());
        f.proof.version = 2;
        f.seal();
        assert!(f.open(&old).is_err());
        assert_eq!(f.weight(&A), Ok(None));
        assert_eq!(f.weight(&B), Ok(Some(10)));
    }

    #[test]
    fn the_cut_binds_the_ordered_crossing_vote_network_profile_rules_and_both_roots() {
        let mut f = Fixture::new();
        let p = f.proof;
        let cut = p.commitment();
        for changed in [
            Proof { direction: Direction::BeforeTransactions, ..p },
            Proof { profile: [81; 32], ..p },
            Proof { rules: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..p },
            Proof { network: [82; 32], ..p },
            Proof { parent: [83; 32], ..p },
            Proof { crossing_ms: 20, ..p },
            Proof { read_ru: p.read_ru + 1, ..p },
            Proof { vote: [84; 32], ..p },
            Proof { conflicts: [85; 32], ..p },
            Proof { registration: [86; 32], ..p },
            Proof { app: [87; 32], ..p },
            Proof { group: [88; 32], ..p },
            Proof { version: 3, ..p },
            Proof { day: 10, ..p },
            Proof { wallet_root: [89; 32], ..p },
            Proof { wallet_count: 0, ..p },
        ] {
            f.proof = changed;
            assert_ne!(changed.commitment(), cut);
            assert!(f.open(&cut).is_err());
        }
        for bad in [
            Proof { parent_ms: p.closes, ..p },
            Proof { parent_ms: 9, ..p },
            Proof { crossing_ms: 19, ..p },
            Proof { crossing_height: 12, ..p },
            Proof { parent_height: u64::MAX, ..p },
            Proof { closes: 21, ..p },
            Proof { rules: 18, ..p },
        ] {
            f.proof = bad;
            f.seal();
            assert!(f.open(&f.proof.commitment()).is_err());
        }
        f.proof = Proof { direction: Direction::BeforeTransactions, crossing_ms: 20, ..p };
        f.seal();
        assert_eq!(f.weight(&A), Ok(Some(10)));
        f.domain.ranked.reverse();
        assert!(f.open(&f.proof.commitment()).is_err());
    }

    #[test]
    fn even_a_recused_or_departed_member_needs_all_the_proofs() {
        let mut f = Fixture::new();
        let k = conflict_key(&f.proof.context(), &B);
        let mut other = f.conflicts.fork();
        other.set(&k, conflict_value(1)).unwrap();
        f.conflicts = other;
        assert!(f.weight(&B).is_err());
        f.conflicts.set(&k, conflict_value(2)).unwrap();
        f.proof.conflicts = f.conflicts.roots().0;
        assert!(f.weight(&B).is_err());
        f.conflicts.delete(&k).unwrap();
        f.conflicts.set(&conflict_key(&f.proof.context(), &G), conflict_value(0)).unwrap();
        f.proof.conflicts = f.conflicts.roots().0;
        assert!(f.weight(&B).is_err());
        f.seal();
        f.conflicts = f.conflicts.witness(&[k].into_iter().collect());
        assert_eq!(f.weight(&B), Ok(None));
        assert!(matches!(f.weight(&C), Err(Fail::Stop(_))));
        f.seal();
        let missing = keys::bound_at(&C, 0);
        let keys = f.state.entries().unwrap().into_iter().map(|(k, _)| k).filter(|k| *k != missing).collect();
        f.state = f.state.witness(&keys);
        assert_eq!(f.weight(&A), Ok(Some(10)));
        assert!(matches!(f.weight(&C), Err(Fail::Stop(_))));
    }

    #[test]
    fn proved_unbound_or_inactive_identities_do_not_count() {
        let mut f = Fixture::new();
        let k = keys::principal(&A);
        let mut p: Principal = typed::get(&f.state, &k).unwrap();
        p.status = Principal::HELD;
        typed::put(&mut f.state, &k, &p).unwrap();
        f.seal();
        assert_eq!(f.weight(&A), Ok(None));
        p.status = Principal::MERGING;
        typed::put(&mut f.state, &k, &p).unwrap();
        f.seal();
        assert!(matches!(f.weight(&A), Err(Fail::Stop(_))));
        p.status = Principal::ACTIVE;
        p.wallets = 0;
        typed::put(&mut f.state, &k, &p).unwrap();
        f.state.delete(&keys::bound_at(&A, 0)).unwrap();
        f.state.delete(&keys::address_binding(&[11; 20])).unwrap();
        f.seal();
        assert_eq!(f.weight(&A), Ok(None));
        p.merged_into = B;
        for status in [Principal::MERGING, Principal::MERGED] {
            p.status = status;
            typed::put(&mut f.state, &k, &p).unwrap();
            f.seal();
            assert_eq!(f.weight(&A), Ok(None));
        }
    }

    #[test]
    fn close_rejects_mixed_or_oversize_lists_and_accepts_large_indexed_imports() {
        let mut definition = GroupDef {
            predicate_mode: group::ALL_CLAUSES,
            stored_excludes: 10_000,
            stored_includes: 1_000,
            ..Default::default()
        };
        assert!(bounded_group(&definition));
        let m = Member { kind: group::PRINCIPAL, value: A };
        definition.excludes.push(m);
        assert!(!bounded_group(&definition));
        definition.stored_excludes = 0;
        definition.includes.push(m);
        assert!(!bounded_group(&definition));
        definition.stored_includes = 0;
        definition.excludes = vec![m; group::MAX_INLINE];
        assert!(bounded_group(&definition));
        definition.excludes.push(m);
        assert!(!bounded_group(&definition));
        definition.excludes.clear();
        definition.includes = vec![m; group::MAX_INLINE + 1];
        assert!(!bounded_group(&definition));
    }

    #[test]
    fn missing_lists_bad_bindings_unknown_identities_and_exhaustion_never_mean_zero_weight() {
        let mut f = Fixture::new();
        let old = f.lists.clone();
        f.lists = HeldLists::new();
        assert!(f.weight(&C).is_err());
        f.lists.insert(9, vec![], vec![]).unwrap();
        assert!(f.weight(&A).is_err());
        f.lists = old;
        f.state.delete(&keys::address_binding(&[11; 20])).unwrap();
        f.seal();
        assert!(f.weight(&A).is_err());
        assert!(f.weight(&G).is_err());
        let mut f = Fixture::new();
        let k = keys::principal(&A);
        let mut p: Principal = typed::get(&f.state, &k).unwrap();
        p.kind = Principal::SHARED;
        typed::put(&mut f.state, &k, &p).unwrap();
        f.seal();
        assert!(f.weight(&A).is_err());
        let mut f = Fixture::new();
        f.meter = Meter::new(7 * f.proof.read_ru, 0, 0);
        assert!(f.weight(&A).is_err());
        assert!(f.meter.out_of_work());
    }
}

pub(super) mod roles;
