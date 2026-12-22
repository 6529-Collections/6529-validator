//! Open a close on two consecutive accepted blocks. Only the executor
//! supplies the authorized cut and the committed tip. Neither comes from
//! the payer. This path does not establish finality or attest skipped slots.
use super::*;

// frame::commit::commitment uses the post-state's two roots. The current
// profiles keep tdh_accounting_root zero. The complete commitment and the
// remaining frame fields are checked by Point::verify against each header.
fn check_pair(e: &Evidence<'_>, crossing_state: &State) -> Result<(), Fail> {
    let p = e.parent;
    let c = e.crossing;
    if p.header.slot.checked_add(1) != Some(c.header.slot)
        || p.header.height.checked_add(1) != Some(c.header.height)
        || p.fields.native_time >= c.fields.native_time
        || p.fields.tdh_accounting_root != ZERO32
        || c.fields.tdh_accounting_root != ZERO32
        || e.parent_state.is_witness()
        || crossing_state.is_witness()
        || e.before_transactions.is_some_and(State::is_witness)
        || e.parent_state.roots() != (p.fields.app_state_root, p.fields.registration_root)
        || crossing_state.roots() != (c.fields.app_state_root, c.fields.registration_root)
    {
        return Err(invariant());
    }
    Ok(())
}

// 'authorized' is the independently verified canonical close receipt for
// this vote. It already binds both block roots, both state commitments,
// placement, the selected roots, applied TDH and the role context and tree.
// A self-consistent certificate for a competing branch is insufficient.
pub(in super::super::super) fn pin(
    slot: &mut Option<Snapshot>,
    d: &Domain,
    authorized: &B32,
    cert: &Certificate,
    e: Evidence<'_>,
    crossing_state: &State,
    meter: &Meter,
) -> Result<(), Fail> {
    if slot.is_some() || *authorized == ZERO32 {
        return Err(invariant());
    }
    check_pair(&e, crossing_state)?;
    let mut candidate = None;
    Snapshot::pin(&mut candidate, d, cert, e, meter)?;
    let snapshot = candidate.ok_or_else(invariant)?;
    if snapshot.cut() != *authorized {
        return Err(invariant());
    }
    *slot = Some(snapshot);
    Ok(())
}

// Test callers supply both complete states, an actual schedule, their own
// branch headers and all role evidence. To build a synthetic role tree,
// derive the context first, then repeat with the completed tree. This
// helper never supplies a role fact or signs a receipt.
#[cfg(test)]
pub(in super::super::super) fn fixture(
    d: &Domain,
    e: &Evidence<'_>,
    crossing_state: &State,
    placement: Placement,
    policy: ClosePolicy,
    (group, version): (B32, u32),
    day: tdh::DayLists,
) -> Result<(Certificate, B32), Fail> {
    check_pair(e, crossing_state)?;
    let selected = match placement {
        Placement::Parent => e.parent,
        Placement::BeforeTransactions { .. } => e.crossing,
    };
    e.parent.header.try_encode().map_err(|_| invariant())?;
    e.crossing.header.try_encode().map_err(|_| invariant())?;
    let mut cert = Certificate {
        parent: e.parent.header.block_root(),
        crossing: e.crossing.header.block_root(),
        placement,
        profile: selected.fields.rule_schedule_root,
        vote: digest(d)?,
        policy,
        group,
        version,
        day,
        role_context: ZERO32,
        conflicts: e.conflicts.roots().0,
    };
    let (proof, _) = e.resolve(d, &cert)?;
    cert.role_context = proof.context();
    Ok((cert, proof.commitment()))
}

#[cfg(test)]
mod tests {
    use super::super::super::super::tally::Tally;
    use super::*;
    use crate::typed::{AddressBinding, BoundAt, Meta};
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1 as NET,
        schedule::{decode_schedule_file, Entry},
        versions,
        wave_ops::origin,
    };

    // These synthetic headers exercise the real commitment computations.
    // They are never submitted as signed headers.
    struct BlockData {
        header: SignedBlockHeader,
        fields: StateCommitment,
        state: State,
    }

    impl BlockData {
        fn new(schedule: &Schedule, slot: u64, height: u64, parent_root: B32, state: State) -> Self {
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
                proposer_key_id: keccak256(b"ordered test proposer"),
                randao_reveal: [0; 96],
                state_commitment: fields.hash(),
                body_root: keccak256(&slot.to_be_bytes()),
                results_root: keccak256(b"ordered test results"),
                body_bytes: 2048,
                body_encoding: 1,
                resources: vec![],
                signature: [0; 96],
            };
            Self { header, fields, state }
        }

        fn point(&self) -> Point<'_> {
            Point { header: &self.header, fields: &self.fields }
        }
    }

    struct Case {
        clock: Schedule,
        d: Domain,
        policy: ClosePolicy,
        group: B32,
        who: B32,
        parent: BlockData,
        crossing: BlockData,
        lists: Arc<HeldLists>,
        roles: State,
        day: tdh::DayLists,
    }

    fn clock() -> (Schedule, u64) {
        let mut rows = decode_schedule_file(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chain-node/release/schedule.bin"
        )))
        .unwrap();
        rows.retain(|r| r.rule_version <= 18);
        let last = rows.last().unwrap();
        let old = Schedule::new(rows.clone(), NET);
        let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
        let first = last.activation_slot + 86_400_000 / step;
        rows.push(Entry::new(19, versions::entry_params(19).unwrap(), first, last.activation_time_ms + 86_400_000));
        (Schedule::new(rows, NET), first + 1)
    }

    impl Case {
        fn new() -> Self {
            let (clock, slot) = clock();
            assert!(clock.check().is_empty());
            let opens = clock.slot_start_ms(slot).unwrap();
            let closes = clock.slot_start_ms(slot + 1).unwrap();
            let who = keccak256(b"ordered test voter");
            let group = keccak256(b"ordered test group");
            let policy = ClosePolicy {
                terms: keccak256(b"ordered test terms"),
                exclude_shared: false,
                exclude_champions: false,
            };
            let d = Domain {
                network: NET,
                action: keccak256(b"ordered test action"),
                policy: policy.commitment(),
                plan: keccak256(b"ordered test plan"),
                kind: 1,
                mode: 3,
                quorum_bps: 500,
                ranked: vec![keccak256(b"first"), keccak256(b"second")],
                binding: Binding {
                    champion: keccak256(b"ordered test champion"),
                    version: 1,
                    source: keccak256(b"ordered test source"),
                    op: lifecycle::ACT,
                    opens,
                    closes,
                    expires: closes + 86_400_000,
                },
            };
            let id = digest(&d).unwrap();
            let mut state = State::new();
            let address = [61; 20];
            let principal = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                anchor: address,
                wallets: 1,
                created_height: 1,
                ..Default::default()
            };
            typed::put(&mut state, &keys::principal(&who), &principal).unwrap();
            typed::put(&mut state, &keys::bound_at(&who, 0), &BoundAt { address }).unwrap();
            let binding =
                AddressBinding { principal_id: who, via: crate::membership::VIA_IMPORTED, ..Default::default() };
            typed::put(&mut state, &keys::address_binding(&address), &binding).unwrap();
            numbers::assign(&mut state, numbers::kind::PRINCIPAL, &ZERO32, &who, 1).unwrap();
            let mut lists = HeldLists::new();
            let leaf = tdh::TdhLeaf { wallet: address, cid: who, identity_tdh: 37, wallet_tdh: 37, wallet_count: 1 };
            lists.insert(9, vec![leaf], vec![]).unwrap();
            let day = lists.roots(9).unwrap();
            typed::put(&mut state, &keys::tdh_day(9), &day.tdh_day()).unwrap();
            typed::put(&mut state, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
            let g = Group { version: 1, controller: who, visibility: 1, active_from: opens, origin: origin::NATIVE };
            let def = GroupDef { predicate_mode: group::ALL_CLAUSES, ..Default::default() };
            typed::put(&mut state, &keys::group(&group), &g).unwrap();
            typed::put(&mut state, &keys::group_def(&group, 1), &def).unwrap();
            write(&mut state, &key(&id), &d.binding.bytes()).unwrap();
            let counter = Counter { count: 1, digest: id, options: 2 };
            state.set(&pending(&id), counter.bytes().to_vec()).unwrap();
            let mark = Marker::checked(2, opens, &d).unwrap();
            state.set(&voted(&id, &who), mark.bytes().to_vec()).unwrap();

            let parent = BlockData::new(&clock, slot, 42, keccak256(b"previous"), state);
            let mut after = parent.state.fork();
            // Deliberately advance the TDH day during the crossing block.
            lists.insert(10, vec![], vec![]).unwrap();
            let next = lists.roots(10).unwrap();
            typed::put(&mut after, &keys::tdh_day(10), &next.tdh_day()).unwrap();
            typed::put(&mut after, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
            let crossing = BlockData::new(&clock, slot + 1, 43, parent.header.block_root(), after);
            Self { clock, d, policy, group, who, parent, crossing, lists: Arc::new(lists), roles: State::new(), day }
        }

        fn evidence(&self) -> Evidence<'_> {
            Evidence {
                tip: self.crossing.header.block_root(),
                schedule: &self.clock,
                parent: self.parent.point(),
                crossing: self.crossing.point(),
                parent_state: &self.parent.state,
                before_transactions: None,
                lists: &self.lists,
                conflicts: &self.roles,
            }
        }

        fn receipt(&self) -> Result<(Certificate, B32), Fail> {
            fixture(
                &self.d,
                &self.evidence(),
                &self.crossing.state,
                Placement::Parent,
                self.policy,
                (self.group, 1),
                self.day,
            )
        }

        fn certify(&mut self) -> (Certificate, B32) {
            let context = self.receipt().unwrap().0.role_context;
            let mut clear = tag(PENDING).to_vec();
            clear.push(0);
            self.roles = State::new();
            self.roles.set(&conflict_key(&context, &self.who), clear).unwrap();
            self.receipt().unwrap()
        }

        fn reject(&self, cert: &Certificate, cut: &B32, e: Evidence<'_>, post: &State) {
            let mut slot = None;
            assert!(pin(&mut slot, &self.d, cut, cert, e, post, &Meter::unlimited()).is_err());
            assert!(slot.is_none());
        }
    }

    #[test]
    fn committed_pair_counts_the_prior_day_and_preserves_the_slot() {
        let mut c = Case::new();
        let (cert, cut) = c.certify();
        let meter = Meter::unlimited();
        let mut slot = None;
        pin(&mut slot, &c.d, &cut, &cert, c.evidence(), &c.crossing.state, &meter).unwrap();
        assert!(pin(&mut slot, &c.d, &cut, &cert, c.evidence(), &c.crossing.state, &meter).is_err());
        Arc::make_mut(&mut c.lists).remove(9);
        let snap = slot.unwrap();
        let view = snap.view(&meter).unwrap();
        assert_eq!(view.cut(), cut);
        let ledger = view.ledger();
        let (who, mark) = ledger.row(1).unwrap();
        let units = view.weight(ledger, &cut, &who).unwrap();
        assert_eq!(units, Some(37));
        let mut tally = Tally::new(&c.d).unwrap();
        tally.include(&c.d, 1, who, units, mark).unwrap();
        let (issued, distinct) = ledger.counts();
        assert_eq!(tally.finish(&c.d, issued, distinct), Ok(Some(c.d.ranked[1])));
    }

    #[test]
    fn even_a_complete_sibling_with_fresh_roles_cannot_replace_the_accepted_block() {
        let mut c = Case::new();
        let (original, cut) = c.certify();
        c.crossing.header.body_root = keccak256(b"sibling");
        c.reject(&original, &cut, c.evidence(), &c.crossing.state);
        let (sibling, other) = c.certify();
        assert_ne!(cut, other);
        c.reject(&sibling, &cut, c.evidence(), &c.crossing.state);
        c.reject(&sibling, &ZERO32, c.evidence(), &c.crossing.state);
        let stale = Evidence { tip: original.crossing, ..c.evidence() };
        c.reject(&sibling, &other, stale, &c.crossing.state);
    }

    #[test]
    fn no_reordering_omitted_slot_or_duplicate_height() {
        let mut c = Case::new();
        let (cert, cut) = c.certify();
        let reversed = Evidence {
            parent: c.crossing.point(),
            crossing: c.parent.point(),
            parent_state: &c.crossing.state,
            ..c.evidence()
        };
        c.reject(&cert, &cut, reversed, &c.parent.state);
        let slot = c.parent.header.slot;
        for (at, height) in [(slot + 2, 43), (slot + 1, 42), (slot + 1, 44)] {
            c.crossing = BlockData::new(&c.clock, at, height, c.parent.header.block_root(), c.crossing.state.fork());
            assert!(c.receipt().is_err());
            c.reject(&cert, &cut, c.evidence(), &c.crossing.state);
        }
    }

    #[test]
    fn post_state_time_and_placement_cannot_be_substituted() {
        let mut c = Case::new();
        let (cert, cut) = c.certify();
        c.reject(&cert, &cut, c.evidence(), &c.parent.state);
        let stale = Evidence { parent_state: &c.crossing.state, ..c.evidence() };
        c.reject(&cert, &cut, stale, &c.crossing.state);
        let sparse = c.crossing.state.witness(&Default::default());
        c.reject(&cert, &cut, c.evidence(), &sparse);
        let (app, registration) = c.parent.state.roots();
        let staged = Evidence { before_transactions: Some(&c.parent.state), ..c.evidence() };
        let replaced = Certificate { placement: Placement::BeforeTransactions { app, registration }, ..cert };
        c.reject(&replaced, &cut, staged, &c.crossing.state);
        c.crossing.fields.native_time += 1;
        c.crossing.header.state_commitment = c.crossing.fields.hash();
        assert!(c.receipt().is_err());
    }

    #[test]
    fn a_later_day_and_a_different_list_for_the_same_day_both_fail() {
        let mut c = Case::new();
        let (cert, cut) = c.certify();
        let changed = Certificate { day: c.lists.roots(10).unwrap(), ..cert };
        c.reject(&changed, &cut, c.evidence(), &c.crossing.state);
        let mut replaced = HeldLists::new();
        replaced.insert(9, vec![], vec![]).unwrap();
        let lists = Arc::new(replaced);
        let wrong = Evidence { lists: &lists, ..c.evidence() };
        c.reject(&cert, &cut, wrong, &c.crossing.state);
        Arc::make_mut(&mut c.lists).remove(9);
        c.reject(&cert, &cut, c.evidence(), &c.crossing.state);
    }
}
