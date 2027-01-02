//! Pin a verified close after the crossing block commits. A block cannot
//! depend on its own ID. The executor supplies its accepted, ordered branch
//! and one persistent slot per vote. This code does not certify consensus,
//! infer placement or derive a role decision from the absence of evidence.
use super::*;
use chain_state::StateCommitment;
use chain_tx::{
    block::SignedBlockHeader,
    rules::joint_version,
    schedule::{schedule_root, Schedule},
};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub(in super::super) enum Placement {
    Parent,
    // The executor separately attests the precise pre-transaction roots.
    // A crossing block's final roots do not prove its execution prefix.
    BeforeTransactions { app: B32, registration: B32 },
}

// Supplied only by the canonical receipt verifier for this vote. In
// particular these are never fields from the account paying to count.
#[derive(Clone, Copy)]
pub(in super::super) struct Certificate {
    pub(in super::super) parent: B32,
    pub(in super::super) crossing: B32,
    pub(in super::super) placement: Placement,
    pub(in super::super) profile: B32,
    pub(in super::super) vote: B32,
    pub(in super::super) policy: ClosePolicy,
    pub(in super::super) group: B32,
    pub(in super::super) version: u32,
    pub(in super::super) day: tdh::DayLists,
    pub(in super::super) role_context: B32,
    pub(in super::super) conflicts: B32,
}

#[derive(Clone, Copy)]
pub(in super::super) struct Point<'a> {
    pub(in super::super) header: &'a SignedBlockHeader,
    pub(in super::super) fields: &'a StateCommitment,
}

impl Point<'_> {
    fn verify(&self, network: B32, schedule: &Schedule, expected: B32) -> Result<u64, Fail> {
        let h = self.header;
        let f = self.fields;
        let rules = schedule.rules_at(h.slot).ok_or_else(invariant)?;
        let entries = schedule.activated(h.slot);
        if expected == ZERO32
            || h.try_encode().is_err()
            || h.block_root() != expected
            || f.hash() != h.state_commitment
            || h.network_id != network
            || f.network_id != network
            || rules.network_id != network
            || h.height != f.height
            || h.rule_version != f.rule_version
            || f.rule_version != rules.version
            || !rules.joint_19()
            || !matches!(rules.joint_version(), 19 | 20)
            || entries.last().map(|e| e.rule_version) != Some(rules.version)
            || schedule_root(entries) != f.rule_schedule_root
            || schedule.slot_start_ms(h.slot) != Some(f.native_time)
            || schedule.epoch(h.slot) != Some(f.epoch)
        {
            return Err(invariant());
        }
        Ok(rules.prices().read())
    }
}

pub(in super::super) struct Evidence<'a> {
    // Current committed tip as observed by the ordered pinning hook.
    pub(in super::super) tip: B32,
    pub(in super::super) schedule: &'a Schedule,
    pub(in super::super) parent: Point<'a>,
    pub(in super::super) crossing: Point<'a>,
    pub(in super::super) parent_state: &'a State,
    pub(in super::super) before_transactions: Option<&'a State>,
    pub(in super::super) lists: &'a Arc<HeldLists>,
    pub(in super::super) conflicts: &'a State,
}

impl<'a> Evidence<'a> {
    fn resolve(&self, d: &Domain, cert: &Certificate) -> Result<(Proof, &'a State), Fail> {
        let p = self.parent.fields;
        let c = self.crossing.fields;
        if self.tip != cert.crossing
            || cert.crossing == cert.parent
            || cert.vote != digest(d)?
            || cert.policy.commitment() != d.policy
            || !self.schedule.check().is_empty()
            || self.crossing.header.parent_root != cert.parent
            || self.parent.header.slot >= self.crossing.header.slot
            || p.height.checked_add(1) != Some(c.height)
            || p.native_time >= d.binding.closes
            || c.native_time < d.binding.closes
            || self.parent_state.roots() != (p.app_state_root, p.registration_root)
        {
            return Err(invariant());
        }
        let parent_read = self.parent.verify(d.network, self.schedule, cert.parent)?;
        let crossing_read = self.crossing.verify(d.network, self.schedule, cert.crossing)?;
        let (direction, state, profile, read_ru) = match (cert.placement, self.before_transactions) {
            (Placement::Parent, None) => (Direction::Parent, self.parent_state, p, parent_read),
            (Placement::BeforeTransactions { app, registration }, Some(state))
                if state.roots() == (app, registration) =>
            {
                (Direction::BeforeTransactions, state, c, crossing_read)
            }
            _ => return Err(invariant()),
        };
        // The active schedule root names the profile at the selected position.
        if cert.profile != profile.rule_schedule_root
            || self.lists.roots(cert.day.day) != Some(cert.day)
            || self.conflicts.roots().0 != cert.conflicts
        {
            return Err(invariant());
        }

        // Proof.parent commits to the ordered pair, including both complete
        // commitments. Siblings sharing state roots and a clock are distinct.
        let mut pair = b"6529/champion/ordered-close/v1".to_vec();
        for id in
            [cert.parent, self.parent.header.state_commitment, cert.crossing, self.crossing.header.state_commitment]
        {
            pair.extend(id);
        }
        let (app, registration) = state.roots();
        let proof = Proof {
            policy: cert.policy,
            network: d.network,
            profile: cert.profile,
            rules: profile.rule_version,
            read_ru,
            vote: cert.vote,
            parent: keccak256(&pair),
            parent_height: p.height,
            parent_ms: p.native_time,
            crossing_height: c.height,
            crossing_ms: c.native_time,
            direction,
            closes: d.binding.closes,
            app,
            registration,
            group: cert.group,
            version: cert.version,
            day: cert.day.day,
            wallet_root: cert.day.wallet_root,
            wallet_count: cert.day.wallet_count,
            conflicts: cert.conflicts,
        };
        Ok((proof, state))
    }
}

pub(in super::super) struct Snapshot {
    opening: Option<(B32, u32)>,
    storage: bool,
    domain: Domain,
    proof: Proof,
    cut: B32,
    state: State,
    lists: Arc<HeldLists>,
    conflicts: State,
    frozen: Option<Arc<roles::accepted::Frozen>>,
}

impl Snapshot {
    #[cfg(test)]
    pub(in super::super) fn pin(
        slot: &mut Option<Self>,
        d: &Domain,
        trusted: &Certificate,
        evidence: Evidence<'_>,
        meter: &Meter,
    ) -> Result<(), Fail> {
        Self::pin_with_roles(slot, d, trusted, evidence, None, meter)
    }

    fn pin_with_roles(
        slot: &mut Option<Self>,
        d: &Domain,
        trusted: &Certificate,
        evidence: Evidence<'_>,
        frozen: Option<Arc<roles::accepted::Frozen>>,
        meter: &Meter,
    ) -> Result<(), Fail> {
        if slot.is_some() {
            return Err(invariant());
        }
        let (proof, state) = evidence.resolve(d, trusted)?;
        if trusted.role_context != proof.context() || trusted.conflicts == ZERO32 {
            return Err(invariant());
        }
        // Check all four applied roots and counts, not only the wallet list.
        meter.add(proof.read_ru.checked_mul(2).ok_or_else(invariant)?)?;
        if tdh::current_day(state)? != Some(trusted.day) {
            return Err(invariant());
        }
        // A missed close can use a parent from before the action cut.
        // Interpret its principals under that exact authenticated row.
        let selected = match proof.direction {
            Direction::Parent => evidence.parent.header,
            Direction::BeforeTransactions => evidence.crossing.header,
        };
        let rules = evidence.schedule.rules_at(selected.slot).ok_or_else(invariant)?;
        let pinned = Self {
            opening: None,
            storage: chain_tx::actions::active(rules),
            domain: d.clone(),
            proof,
            cut: proof.commitment(),
            state: state.fork(),
            lists: Arc::clone(evidence.lists),
            conflicts: evidence.conflicts.fork(),
            frozen,
        };
        // Check the actual binding, counters, group version and role tree size.
        // Sparse paths are still required for every row as it is consumed.
        pinned.view(meter)?;
        *slot = Some(pinned);
        Ok(())
    }

    pub(in super::super) fn cut(&self) -> B32 {
        self.cut
    }

    pub(in super::super) fn view<'a>(&'a self, meter: &'a Meter) -> Result<Membership<'a>, Fail> {
        Membership::with_roles(
            &self.domain,
            &self.cut,
            self.proof,
            &self.state,
            self.lists.as_ref(),
            (&self.conflicts, self.frozen.as_deref(), self.storage),
            meter,
        )
    }
}

#[cfg(test)]
pub(in super::super) mod tests {
    use super::*;
    use crate::typed::{AddressBinding, BoundAt, Meta};
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1 as NET,
        schedule::{decode_schedule_file, Entry},
        versions,
        wave_ops::origin,
    };

    const A: B32 = [11; 32];
    const G: B32 = [12; 32];

    struct Fixture {
        schedule: Schedule,
        domain: Domain,
        cert: Certificate,
        parent: (SignedBlockHeader, StateCommitment),
        crossing: (SignedBlockHeader, StateCommitment),
        state: State,
        staged: State,
        lists: Arc<HeldLists>,
        conflicts: State,
    }

    pub(in super::super::super) fn clock() -> (Schedule, u64) {
        let mut rows = decode_schedule_file(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chain-node/release/schedule.bin"
        )))
        .unwrap();
        rows.retain(|e| e.rule_version <= 18);
        let last = rows.last().unwrap();
        assert_eq!(last.rule_version, 18);
        let old = Schedule::new(rows.clone(), NET);
        let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
        let first = last.activation_slot + 86_400_000 / step;
        rows.push(Entry::new(19, versions::entry_params(19).unwrap(), first, last.activation_time_ms + 86_400_000));
        let schedule = Schedule::new(rows, NET);
        assert!(schedule.check().is_empty());
        (schedule, first + 1)
    }

    // Synthetic commitment fixtures, never admitted as signed blocks.
    pub(in super::super::super) fn point(
        schedule: &Schedule,
        slot: u64,
        height: u64,
        parent_root: B32,
        state: &State,
    ) -> (SignedBlockHeader, StateCommitment) {
        let (app_state_root, registration_root) = state.roots();
        let fields = StateCommitment {
            network_id: NET,
            rule_version: 19,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            height,
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..Default::default()
        };
        let header = SignedBlockHeader {
            network_id: NET,
            rule_version: 19,
            slot,
            height,
            parent_root,
            proposer_key_id: [91; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: [90; 32],
            results_root: [92; 32],
            body_bytes: 2048,
            body_encoding: 1,
            resources: vec![],
            signature: [0; 96],
        };
        (header, fields)
    }

    fn define(state: &mut State, version: u32, mode: u8) {
        let g = Group { version, controller: A, visibility: 1, active_from: 10, origin: origin::NATIVE };
        let def = GroupDef { predicate_mode: mode, ..Default::default() };
        typed::put(state, &keys::group(&G), &g).unwrap();
        typed::put(state, &keys::group_def(&G, version), &def).unwrap();
    }

    impl Fixture {
        fn new() -> Self {
            let (schedule, slot) = clock();
            let policy = ClosePolicy { terms: [3; 32], exclude_shared: false, exclude_champions: false };
            let opens = schedule.slot_start_ms(slot).unwrap();
            let closes = schedule.slot_start_ms(slot + 1).unwrap();
            let domain = Domain {
                network: NET,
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
                    opens,
                    closes,
                    expires: closes + 86_400_000,
                },
            };
            let vote = digest(&domain).unwrap();
            let mut state = State::new();
            let address = [11; 20];
            let p = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: address,
                wallets: 1,
                created_height: 1,
                ..Default::default()
            };
            typed::put(&mut state, &keys::principal(&A), &p).unwrap();
            typed::put(&mut state, &keys::bound_at(&A, 0), &BoundAt { address }).unwrap();
            typed::put(
                &mut state,
                &keys::address_binding(&address),
                &AddressBinding { principal_id: A, via: crate::membership::VIA_IMPORTED, ..Default::default() },
            )
            .unwrap();
            numbers::assign(&mut state, numbers::kind::PRINCIPAL, &ZERO32, &A, 1).unwrap();
            let mut lists = HeldLists::new();
            lists
                .insert(
                    9,
                    vec![tdh::TdhLeaf { wallet: address, cid: A, identity_tdh: 30, wallet_tdh: 30, wallet_count: 1 }],
                    vec![],
                )
                .unwrap();
            let day = lists.roots(9).unwrap();
            typed::put(&mut state, &keys::tdh_day(9), &day.tdh_day()).unwrap();
            typed::put(&mut state, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
            define(&mut state, 1, group::ALL_CLAUSES);
            write(&mut state, &key(&vote), &domain.binding.bytes()).unwrap();
            let counter = Counter { options: 2, count: 1, digest: vote };
            state.set(&pending(&vote), counter.bytes().to_vec()).unwrap();
            state.set(&voted(&vote, &A), Marker::checked(1, opens, &domain).unwrap().bytes().to_vec()).unwrap();
            let mut staged = state.fork();
            define(&mut staged, 2, group::LIST_ONLY);
            let parent = point(&schedule, slot, 42, [80; 32], &state);
            // Slot gaps are legal. These are consecutive produced heights.
            let crossing = point(&schedule, slot + 2, 43, parent.0.block_root(), &state);
            let conflicts = State::new();
            let cert = Certificate {
                parent: parent.0.block_root(),
                crossing: crossing.0.block_root(),
                placement: Placement::Parent,
                profile: parent.1.rule_schedule_root,
                vote,
                policy,
                group: G,
                version: 1,
                day,
                role_context: ZERO32,
                conflicts: conflicts.roots().0,
            };
            let mut f =
                Self { schedule, domain, cert, parent, crossing, state, staged, lists: Arc::new(lists), conflicts };
            f.roles();
            f
        }

        fn evidence(&self) -> Evidence<'_> {
            Evidence {
                tip: self.crossing.0.block_root(),
                schedule: &self.schedule,
                parent: Point { header: &self.parent.0, fields: &self.parent.1 },
                crossing: Point { header: &self.crossing.0, fields: &self.crossing.1 },
                parent_state: &self.state,
                before_transactions: match self.cert.placement {
                    Placement::Parent => None,
                    Placement::BeforeTransactions { .. } => Some(&self.staged),
                },
                lists: &self.lists,
                conflicts: &self.conflicts,
            }
        }

        fn roles(&mut self) {
            let context = self.evidence().resolve(&self.domain, &self.cert).unwrap().0.context();
            self.cert.role_context = context;
            self.conflicts = State::new();
            let mut clear = tag(PENDING).to_vec();
            clear.push(0);
            self.conflicts.set(&conflict_key(&context, &A), clear).unwrap();
            self.cert.conflicts = self.conflicts.roots().0;
        }

        fn pin(&self) -> Snapshot {
            let mut slot = None;
            Snapshot::pin(&mut slot, &self.domain, &self.cert, self.evidence(), &Meter::unlimited()).unwrap();
            slot.unwrap()
        }
    }

    fn reject(d: &Domain, c: &Certificate, e: Evidence<'_>) {
        let mut slot = None;
        assert!(Snapshot::pin(&mut slot, d, c, e, &Meter::unlimited()).is_err());
        assert!(slot.is_none());
    }

    #[test]
    fn one_pin_preserves_state_lists_and_roles_after_head_changes() {
        let mut f = Fixture::new();
        let mut slot = Some(f.pin());
        let cut = slot.as_ref().unwrap().cut();
        assert!(Snapshot::pin(&mut slot, &f.domain, &f.cert, f.evidence(), &Meter::unlimited()).is_err());
        assert_eq!(slot.as_ref().unwrap().cut(), cut);
        define(&mut f.state, 2, group::LIST_ONLY);
        f.conflicts.delete(&conflict_key(&f.cert.role_context, &A)).unwrap();
        Arc::make_mut(&mut f.lists).remove(9);
        f.domain.ranked.reverse();
        let snap = slot.unwrap();
        for _ in 0..2 {
            let meter = Meter::unlimited();
            let view = snap.view(&meter).unwrap();
            assert_eq!(view.cut(), cut);
            assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 1);
            assert_eq!(view.weight(view.ledger(), &cut, &A), Ok(Some(30)));
        }
    }

    #[test]
    fn exact_pre_transaction_state_requires_separate_receipt_and_role_context() {
        let mut f = Fixture::new();
        let old = f.pin();
        let (app, registration) = f.staged.roots();
        f.cert.placement = Placement::BeforeTransactions { app, registration };
        f.cert.version = 2;
        reject(&f.domain, &f.cert, f.evidence());
        f.roles();
        let selected = f.pin();
        assert_ne!(selected.cut(), old.cut());
        let meter = Meter::unlimited();
        let m = selected.view(&meter).unwrap();
        assert_eq!(m.weight(m.ledger(), &m.cut(), &A), Ok(None));
        assert!(m.weight(m.ledger(), &old.cut(), &A).is_err());
        for replacement in [None, Some(&f.state)] {
            reject(&f.domain, &f.cert, Evidence { before_transactions: replacement, ..f.evidence() });
        }
    }

    #[test]
    fn partial_witness_retains_the_gap_instead_of_reading_the_new_head() {
        let mut f = Fixture::new();
        let expected = f.pin().cut();
        let omitted = keys::bound_at(&A, 0);
        let available = f.state.entries().unwrap().into_iter().map(|(k, _)| k).filter(|k| *k != omitted).collect();
        let full = f.state.fork();
        f.state = f.state.witness(&available);
        let pinned = f.pin();
        assert_eq!(expected, pinned.cut());
        f.state = full;
        let meter = Meter::unlimited();
        let m = pinned.view(&meter).unwrap();
        assert!(matches!(m.weight(m.ledger(), &expected, &A), Err(Fail::Stop(_))));
        assert_eq!(f.pin().cut(), expected);
    }

    #[test]
    fn selector_changes_the_role_context_even_when_the_state_is_identical() {
        let mut f = Fixture::new();
        let old = f.pin().cut();
        f.staged = f.state.fork();
        let (app, registration) = f.staged.roots();
        f.cert.placement = Placement::BeforeTransactions { app, registration };
        reject(&f.domain, &f.cert, f.evidence());
        f.roles();
        assert_ne!(old, f.pin().cut());
        f.conflicts = State::new();
        f.cert.conflicts = f.conflicts.roots().0;
        reject(&f.domain, &f.cert, f.evidence());
    }

    #[test]
    fn same_time_sibling_same_roots_is_a_different_cut() {
        let mut f = Fixture::new();
        let old = f.pin();
        let receipt = f.cert;
        f.crossing.0.body_root = [56; 32];
        reject(&f.domain, &receipt, f.evidence());
        f.cert.crossing = f.crossing.0.block_root();
        reject(&f.domain, &f.cert, f.evidence());
        f.roles();
        assert_ne!(f.pin().cut(), old.cut());
        reject(&f.domain, &f.cert, Evidence { tip: receipt.crossing, ..f.evidence() });
        f.crossing.0.parent_root = [60; 32];
        f.cert.crossing = f.crossing.0.block_root();
        assert!(f.evidence().resolve(&f.domain, &f.cert).is_err());
    }

    #[test]
    fn mismatch_or_exhaustion_never_populates_a_slot() {
        let f = Fixture::new();
        let mut empty = None;
        assert!(Snapshot::pin(&mut empty, &f.domain, &f.cert, f.evidence(), &Meter::new(0, 0, 0)).is_err());
        assert!(empty.is_none());
        let mut wrong = f.parent.1.clone();
        wrong.tdh_export_hash = [46; 32];
        reject(
            &f.domain,
            &f.cert,
            Evidence { parent: Point { fields: &wrong, ..f.evidence().parent }, ..f.evidence() },
        );
        let mut wrong = f.crossing.1.clone();
        wrong.registration_root = [48; 32];
        reject(
            &f.domain,
            &f.cert,
            Evidence { crossing: Point { fields: &wrong, ..f.evidence().crossing }, ..f.evidence() },
        );
        reject(&f.domain, &f.cert, Evidence { parent_state: &f.staged, ..f.evidence() });
        reject(&f.domain, &f.cert, Evidence { before_transactions: Some(&f.staged), ..f.evidence() });
        let mut other = (*f.lists).clone();
        other.remove(9);
        reject(&f.domain, &f.cert, Evidence { lists: &Arc::new(other), ..f.evidence() });
        for bad in [
            Certificate { profile: [70; 32], ..f.cert },
            Certificate { vote: [71; 32], ..f.cert },
            Certificate { conflicts: [72; 32], ..f.cert },
            Certificate { day: tdh::DayLists { actors_count: 1, ..f.cert.day }, ..f.cert },
            Certificate { role_context: ZERO32, ..f.cert },
        ] {
            reject(&f.domain, &bad, f.evidence());
        }
    }

    #[test]
    fn self_consistent_headers_still_need_the_schedule_and_direct_close_crossing() {
        let mut f = Fixture::new();
        let original = f.crossing.1.clone();
        for bad in [
            StateCommitment { height: 44, ..original.clone() },
            StateCommitment { epoch: original.epoch + 1, ..original.clone() },
            StateCommitment { native_time: original.native_time + 1, ..original.clone() },
            StateCommitment { rule_schedule_root: ZERO32, ..original.clone() },
            StateCommitment { network_id: ZERO32, ..original.clone() },
            StateCommitment { rule_version: 18, ..original.clone() },
        ] {
            f.crossing.1 = bad;
            f.crossing.0.height = f.crossing.1.height;
            f.crossing.0.state_commitment = f.crossing.1.hash();
            f.cert.crossing = f.crossing.0.block_root();
            assert!(f.evidence().resolve(&f.domain, &f.cert).is_err());
        }
        f.crossing = point(&f.schedule, f.parent.0.slot + 1, 43, f.cert.parent, &f.state);
        f.cert.crossing = f.crossing.0.block_root();
        f.roles();
        assert_eq!(f.pin().proof.crossing_ms, f.domain.binding.closes);
        f.domain.binding.closes += 1;
        f.cert.vote = digest(&f.domain).unwrap();
        assert!(f.evidence().resolve(&f.domain, &f.cert).is_err());
    }
}

// A certified direction must still match the one accepted at opening.
// Service may never use the crossing block's own newly committed ID.
impl Snapshot {
    pub(in super::super) fn check_plan(
        &self,
        cx: &Cx<'_>,
        profile: B32,
        rules: u32,
        (group, version): (B32, u32),
        pre_tx: bool,
        first: u64,
    ) -> Result<(), Fail> {
        let p = &self.proof;
        let slot = cx.params.epochs.slot_at(p.crossing_ms).ok_or_else(invariant)?;
        if p.profile != profile
            || p.rules != rules
            || p.group != group
            || p.version != version
            || matches!(p.direction, Direction::BeforeTransactions) != pre_tx
            || slot >= first
            || cx.block.height <= p.crossing_height
            || cx.block.time_ms <= p.crossing_ms
        {
            return Err(invariant());
        }
        Ok(())
    }
}

#[cfg(test)]
pub(in super::super) mod ordered;

impl Snapshot {
    // Called by the retained, authenticated branch verifier after proving
    // that this precise profile selected the original funding terms.
    pub(in super::super) fn bind_opening(mut self, profile: B32, rules: u32) -> Self {
        self.opening = Some((profile, rules));
        self
    }

    /// The service may run after one or more missed slots. A delayed close
    /// uses the last accepted parent, never a later transaction prefix.
    pub(in super::super) fn check_paid_plan(
        &self,
        cx: &Cx<'_>,
        profile: B32,
        rules: u32,
        (group, version): (B32, u32),
        pre_tx: bool,
        first: u64,
    ) -> Result<(), Fail> {
        let p = &self.proof;
        let slot_at = |t| cx.params.epochs.slot_at(t).ok_or_else(invariant);
        let last_open = slot_at(p.closes.checked_sub(1).ok_or_else(invariant)?)?;
        let first_due = last_open.checked_add(2).ok_or_else(invariant)?;
        let selected = slot_at(p.crossing_ms)?;
        let now = slot_at(cx.block.time_ms)?;
        let selected_ms = match p.direction {
            Direction::BeforeTransactions => p.crossing_ms,
            Direction::Parent => p.parent_ms,
        };
        let action_cut = self.domain.carries_opening(&cx.params.rules, rules, selected_ms)
            && p.rules == cx.params.rules.version
            && p.network == self.domain.network
            && p.profile != profile;
        let successor =
            joint_version(rules) == 19 && joint_version(p.rules) == 20 && cx.params.rules.joint_version() == 20;
        let covered = (p.profile == profile && p.rules == rules) || action_cut || successor;
        if !pre_tx
            || self.opening != Some((profile, rules))
            || profile == ZERO32
            || p.profile == ZERO32
            || (cx.params.rules.version < 21 && !covered)
            || p.group != group
            || p.version != version
            || !matches!((joint_version(rules), cx.params.rules.joint_version()), (19, 19 | 20) | (20, 20))
            || p.closes != self.domain.binding.closes
            || p.parent_ms >= p.closes
            || p.crossing_ms < p.closes
            || matches!(p.direction, Direction::BeforeTransactions) != (p.closes == p.crossing_ms)
            || first != first_due
            || now < first
            || now <= selected
            || cx.block.height <= p.crossing_height
            || cx.block.time_ms <= p.crossing_ms
        {
            return Err(invariant());
        }
        // Only after the retained record has been checked may Rule 21
        // and later charge a normal refusal for an unsupported cut.
        require(covered, codes::FIELD_RULE)
    }
}

pub(in super::super) mod retained;
