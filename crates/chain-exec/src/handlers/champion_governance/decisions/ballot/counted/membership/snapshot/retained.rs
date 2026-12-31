//! Retain one verified close outside the block whose ID it uses. The
//! ordered executor provides an independent accepted opening and the
//! canonical pair at that position, including on recovery. Its archive
//! supplies the immutable states, lists and any pre-transaction prefix.
//! A payer cannot choose any of them or authorize a role classification.
use super::super::super::product::validate_receipt;
use super::super::roles::VerifiedRoles;
use super::*;
#[cfg(test)]
use chain_state::Overlay;

// Extracted from the verified reservation and canonical placement by the
// executor. The ordinal is the original occurrence within the accepted
// order. Zero is valid. No local sequence number stands in for it.
#[derive(Clone, Copy)]
pub(in super::super::super) struct Seal {
    pub(in super::super::super) parent: B32,
    pub(in super::super::super) crossing: B32,
    pub(in super::super::super) ordinal: u64,
    pub(in super::super::super) ticket: B32,
    pub(in super::super::super) placement: Placement,
    pub(in super::super::super) profile: B32,
    pub(in super::super::super) rules: u32,
    pub(in super::super::super) policy: ClosePolicy,
    pub(in super::super::super) group: B32,
    pub(in super::super::super) version: u32,
    pub(in super::super::super) crossing_slack: u64,
    pub(in super::super::super) first: u64,
    // Ordinary paid counts may reconstruct the accepted crossing even
    // after a long production gap. This is never supplied by a payer.
    pub(in super::super::super) paid: bool,
}

pub(in super::super::super) struct Frame<'a> {
    // Verified canonical block at the historical crossing position, even
    // when the current head has since advanced.
    pub(in super::super::super) tip: B32,
    pub(in super::super::super) schedule: &'a Schedule,
    pub(in super::super::super) parent: Point<'a>,
    pub(in super::super::super) crossing: Point<'a>,
    pub(in super::super::super) parent_state: &'a State,
    pub(in super::super::super) crossing_state: &'a State,
    pub(in super::super::super) before_transactions: Option<&'a State>,
    pub(in super::super::super) lists: &'a Arc<HeldLists>,
}

// Bind the approved clock and issuance bound across every intervening
// activation, including those skipped by block production. Never use
// the current head's prices or a payer's claimed opening as a substitute.
pub(in super::super::super) fn covers(
    schedule: &Schedule,
    initial: &chain_tx::rules::Rules,
    from: u64,
    through: u64,
) -> bool {
    use chain_tx::rules::SECTION_TXS;
    let Some(i) = schedule.index_at(from) else { return false };
    let Some(j) = schedule.index_at(through) else { return false };
    if from > through
        || schedule.rules_at(from) != Some(initial)
        || !initial.joint_19()
        || !matches!(initial.joint_version(), 19 | 20)
    {
        return false;
    }
    let Some(interval) = schedule.entries().get(i..=j) else { return false };
    let mut previous = initial.version;
    for entry in interval.iter().skip(1) {
        let Some(r) = schedule.rules_at(entry.activation_slot) else { return false };
        // Replaying under newer currency rules cannot permit more identity
        // writers, a different import, a changed clock or larger aliases.
        if !matches!((chain_tx::rules::joint_version(previous), r.joint_version()), (19, 19 | 20) | (20, 20))
            || !r.joint_19()
            || r.version != entry.rule_version
            || r.network_id != initial.network_id
            || r.slot_ms != initial.slot_ms
            || r.slots_per_epoch != initial.slots_per_epoch
            || r.section_cap(SECTION_TXS).max_items > initial.section_cap(SECTION_TXS).max_items
            || r.import_file_hash != initial.import_file_hash
            || r.waves_import_file_hash != initial.waves_import_file_hash
            || r.handle_fix_file_hash != initial.handle_fix_file_hash
            || r.max_wallets_per_identity > initial.max_wallets_per_identity
            || r.max_merged_aliases > initial.max_merged_aliases
        {
            return false;
        }
        previous = r.version;
    }
    true
}

impl Frame<'_> {
    fn evidence<'a>(&'a self, conflicts: &'a State) -> Evidence<'a> {
        Evidence {
            tip: self.tip,
            schedule: self.schedule,
            parent: self.parent,
            crossing: self.crossing,
            parent_state: self.parent_state,
            before_transactions: self.before_transactions,
            lists: self.lists,
            conflicts,
        }
    }

    pub(in super::super) fn select(&self, d: &Domain, seal: &Seal) -> Result<&State, Fail> {
        let parent = self.parent;
        let crossing = self.crossing;
        let schedule = self.schedule;
        if !schedule.check().is_empty()
            || seal.ticket == ZERO32
            || seal.crossing != self.tip
            || seal.parent != crossing.header.parent_root
            || parent.header.height.checked_add(1) != Some(crossing.header.height)
            || self.parent_state.is_witness()
            || self.crossing_state.is_witness()
            || self.parent_state.roots() != (parent.fields.app_state_root, parent.fields.registration_root)
            || self.crossing_state.roots() != (crossing.fields.app_state_root, crossing.fields.registration_root)
        {
            return Err(invariant());
        }

        // The funded plan uses the first scheduled slot starting at or
        // after close. Compute its ceiling using the actual schedule. A
        // direct accepted parent proves that no other block intervened.
        // Only legacy reserved proofs bound the number of skipped slots.
        // An ordinary paid count still pins the first possible close, but
        // its actual accepted successor can be arbitrarily late.
        let close = d.binding.closes;
        let prior = schedule.slot_at_ms(close.checked_sub(1).ok_or_else(invariant)?).ok_or_else(invariant)?;
        let base = prior.checked_add(1).ok_or_else(invariant)?;
        let first = base.checked_add(seal.crossing_slack).and_then(|n| n.checked_add(1)).ok_or_else(invariant)?;
        let missed = crossing
            .header
            .slot
            .checked_sub(parent.header.slot)
            .and_then(|n| n.checked_sub(1))
            .ok_or_else(invariant)?;
        if first != seal.first
            || schedule.slot_start_ms(prior).ok_or_else(invariant)? >= close
            || schedule.slot_start_ms(base).ok_or_else(invariant)? < close
            || schedule.slot_start_ms(first).is_none()
            || parent.header.slot >= base
            || crossing.header.slot < base
            || (seal.paid
                && (seal.crossing_slack != 0
                    || matches!(seal.placement, Placement::BeforeTransactions { .. })
                        != (crossing.fields.native_time == close)))
            || (!seal.paid && (crossing.header.slot >= first || missed > seal.crossing_slack))
        {
            return Err(invariant());
        }
        if seal.paid {
            let opening = schedule.slot_at_ms(d.binding.opens).ok_or_else(invariant)?;
            let initial = schedule.rules_at(opening).ok_or_else(invariant)?;
            if opening > parent.header.slot
                || schedule.slot_start_ms(opening) != Some(d.binding.opens)
                || seal.ordinal >= u64::from(initial.section_cap(chain_tx::rules::SECTION_TXS).max_items)
                || initial.version != seal.rules
                || initial.network_id != d.network
                || schedule_root(schedule.activated(opening)) != seal.profile
                || !covers(schedule, initial, opening, base)
            {
                return Err(invariant());
            }
        }
        for (point, accepted) in [(parent, seal.parent), (crossing, seal.crossing)] {
            // Only independently authenticated paid cuts may span a
            // transition. Both ordered headers retain their actual profile.
            if (!seal.paid
                && (point.fields.rule_version != seal.rules || point.fields.rule_schedule_root != seal.profile))
                || point.fields.tdh_accounting_root != ZERO32
            {
                return Err(invariant());
            }
            point.verify(d.network, schedule, accepted)?;
        }
        match (seal.placement, self.before_transactions) {
            (Placement::Parent, None) => Ok(self.parent_state),
            (Placement::BeforeTransactions { app, registration }, Some(prefix))
                if !prefix.is_witness() && prefix.roots() == (app, registration) =>
            {
                Ok(prefix)
            }
            _ => Err(invariant()),
        }
    }

    fn certificate(
        &self,
        d: &Domain,
        seal: &Seal,
        meter: &Meter,
        conflicts: B32,
        role_context: B32,
    ) -> Result<Certificate, Fail> {
        let selected = self.select(d, seal)?;
        let price = self.schedule.rules_at(self.crossing.header.slot).ok_or_else(invariant)?.prices().read();
        // Two sticky records, optional prefix, Meta and applied TDH day.
        let reads = 4 + u64::from(self.before_transactions.is_some());
        meter.add(price.checked_mul(reads).ok_or_else(invariant)?)?;
        validate_receipt(self.parent_state, d, &seal.ticket)?;
        validate_receipt(self.crossing_state, d, &seal.ticket)?;
        if let Some(prefix) = self.before_transactions {
            validate_receipt(prefix, d, &seal.ticket)?;
        }
        let day = tdh::current_day(selected)?.ok_or_else(invariant)?;
        if self.lists.roots(day.day) != Some(day) {
            return Err(invariant());
        }
        Ok(Certificate {
            parent: seal.parent,
            crossing: seal.crossing,
            placement: seal.placement,
            profile: match seal.placement {
                Placement::Parent => self.parent.fields.rule_schedule_root,
                Placement::BeforeTransactions { .. } => self.crossing.fields.rule_schedule_root,
            },
            vote: digest(d)?,
            policy: seal.policy,
            group: seal.group,
            version: seal.version,
            day,
            role_context,
            conflicts,
        })
    }
}

// The conflict tree is built *after* its key namespace is known. This
// calculation returns only that namespace. No row, pin or weight can be
// obtained from it. The context preimage intentionally has no role root.
pub(in super::super::super) fn context(d: &Domain, seal: &Seal, frame: &Frame<'_>, meter: &Meter) -> Result<B32, Fail> {
    let pending_roles = State::new();
    let cert = frame.certificate(d, seal, meter, pending_roles.roots().0, ZERO32)?;
    let (proof, selected) = frame.evidence(&pending_roles).resolve(d, &cert)?;
    // Check group, definition, Meta, day, counter, binding and cast count.
    meter.add(proof.read_ru.checked_mul(7).ok_or_else(invariant)?)?;
    proof.check(d, &proof.commitment(), selected, frame.lists.as_ref())?;
    Ledger::on(selected, d, &proof.vote)?;
    Ok(proof.context())
}

pub(in super::super::super) fn rebuild(
    d: &Domain,
    seal: &Seal,
    frame: &Frame<'_>,
    roles: &VerifiedRoles,
    meter: &Meter,
) -> Result<Snapshot, Fail> {
    let rows = roles.rows();
    if roles.commitment() == ZERO32
        || roles.context() == ZERO32
        || rows.roots().0 != roles.root()
        || rows.len() != (if roles.frozen.is_some() { 1 } else { roles.count() }, 0)
    {
        return Err(invariant());
    }
    let cert = frame.certificate(d, seal, meter, roles.root(), roles.context())?;
    let mut slot = None;
    // Pin rechecks the exact position, group and issued population against
    // this independently verified role tree. No current state is consulted.
    Snapshot::pin_with_roles(&mut slot, d, &cert, frame.evidence(rows), roles.frozen.clone(), meter)?;
    slot.ok_or_else(invariant)
}

#[cfg(test)]
fn retained_key(vote: &B32) -> Vec<u8> {
    KeyBuilder::new(PENDING).b32(vote).u8(10).build()
}

// Fixed widths. The cut binds the full ordered pair commitment, selected
// state and policy, registration, TDH list, group and every role answer.
// Keep the branch coordinates and roots explicit for recovery lookup.
#[cfg(test)]
fn record(s: &Snapshot, seal: &Seal, roles: &VerifiedRoles) -> Vec<u8> {
    let p = &s.proof;
    let mut bytes = tag(PENDING).to_vec();
    bytes.push(0x8a);
    for id in [
        p.vote,
        seal.ticket,
        seal.parent,
        seal.crossing,
        p.app,
        p.registration,
        p.group,
        p.wallet_root,
        roles.context(),
        roles.root(),
        roles.commitment(),
        s.cut(),
    ] {
        bytes.extend(id);
    }
    for n in [seal.ordinal, seal.crossing_slack, seal.first, roles.count()] {
        bytes.extend(n.to_be_bytes());
    }
    for n in [p.version, p.day, p.wallet_count] {
        bytes.extend(n.to_be_bytes());
    }
    bytes.push(match p.direction {
        Direction::Parent => 1,
        Direction::BeforeTransactions => 2,
    });
    bytes.extend(p.crossing_height.to_be_bytes());
    bytes
}

// Only the after-commit store owns this overlay. Publish its diff with
// the archive retention references. It never enters the crossing block.
#[cfg(test)]
pub(in super::super::super) fn retain(
    side: &mut Overlay<'_, State>,
    d: &Domain,
    seal: &Seal,
    frame: &Frame<'_>,
    roles: &VerifiedRoles,
    meter: &Meter,
) -> Result<Snapshot, Fail> {
    let s = rebuild(d, seal, frame, roles, meter)?;
    let key = retained_key(&s.proof.vote);
    meter.add(s.proof.read_ru)?;
    if side.get(&key).map_err(AccessError::State)?.is_some() {
        return Err(invariant());
    }
    side.set(&key, record(&s, seal, roles)).map_err(AccessError::State)?;
    Ok(s)
}

// Recovery compares every byte against a fresh verification of the
// historical branch, never parsing the cache as a source of authority.
#[cfg(test)]
pub(in super::super::super) fn reopen(
    side: &State,
    d: &Domain,
    seal: &Seal,
    frame: &Frame<'_>,
    roles: &VerifiedRoles,
    meter: &Meter,
) -> Result<Snapshot, Fail> {
    let s = rebuild(d, seal, frame, roles, meter)?;
    meter.add(s.proof.read_ru)?;
    let saved = side.get(&retained_key(&s.proof.vote)).map_err(AccessError::State)?;
    if saved != Some(record(&s, seal, roles)) {
        return Err(invariant());
    }
    Ok(s)
}

#[cfg(test)]
pub(in super::super::super) fn rules_switch(clock: &mut Schedule, from: u64, days: u64) -> u64 {
    use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
    use chain_tx::{params::CURRENCY_ASSET, rules::Rules, schedule::Entry};
    let mut rows = clock.activated(from).to_vec();
    let day = 86_400_000;
    let held = clock.rules_at(from).unwrap().clone();
    let earliest = chain_tx::schedule::rows_to_switch(&mut rows, day / u64::from(held.slot_ms)).1;
    let when = earliest + (days - 1) * day;
    let slot = clock.slot_at_ms(when).unwrap();
    let rule = Rules {
        min_tx_rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
        issuance_start_day: (when / day).try_into().unwrap(),
        currency_asset: chain_tx::ids::asset_6529(),
        ..held
    };
    let params = [0x0601, 0x0902, CURRENCY_ASSET].into_iter().map(|key| (key, rule.param(key).unwrap())).collect();
    rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, params, slot, when));
    *clock = Schedule::new(rows, NET);
    assert!(clock.check().is_empty(), "{:?}", clock.check());
    slot
}

/// Install one complete, currently held TDH day plus an active open group.
/// The caller supplies its own already issued, direct PERSON principal.
#[cfg(test)]
pub(in super::super::super) fn voter_fixture(
    s: &mut State,
    who: B32,
    address: [u8; 20],
    group: B32,
    version: u32,
    opens: u64,
) -> Arc<HeldLists> {
    use crate::typed::{AddressBinding, BoundAt, Meta};
    use chain_tx::wave_ops::origin;

    issued(s, &who, counter_end(s).unwrap()).unwrap();
    let p: Principal = typed::get_present(s, &keys::principal(&who), "missing voter").unwrap();
    assert_eq!(p.kind, Principal::PERSON);
    assert_eq!(p.status, Principal::ACTIVE);
    assert_eq!(p.wallets, 1);
    assert_eq!(p.anchor, address);
    if s.get(&keys::bound_at(&who, 0)).unwrap().is_none() {
        typed::put(s, &keys::bound_at(&who, 0), &BoundAt { address }).unwrap();
    }
    let linked: BoundAt = typed::get_present(s, &keys::bound_at(&who, 0), "missing link").unwrap();
    assert_eq!(linked.address, address);
    if s.get(&keys::address_binding(&address)).unwrap().is_none() {
        let binding = AddressBinding { principal_id: who, via: crate::membership::VIA_IMPORTED, ..Default::default() };
        typed::put(s, &keys::address_binding(&address), &binding).unwrap();
    }
    assert_eq!(crate::money::bound_to(s, &address).unwrap(), Some(who));
    let day = u32::try_from(opens / 86_400_000).unwrap();
    let leaf = tdh::TdhLeaf { wallet: address, cid: who, identity_tdh: 37, wallet_tdh: 37, wallet_count: 1 };
    let mut lists = HeldLists::new();
    lists.insert(day, vec![leaf], vec![]).unwrap();
    typed::put(s, &keys::tdh_day(day), &lists.roots(day).unwrap().tdh_day()).unwrap();
    typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    let g = Group { version, controller: who, visibility: 1, active_from: opens, origin: origin::NATIVE };
    let def = GroupDef { predicate_mode: group::ALL_CLAUSES, ..Default::default() };
    typed::put(s, &keys::group(&group), &g).unwrap();
    typed::put(s, &keys::group_def(&group, version), &def).unwrap();
    Arc::new(lists)
}

#[cfg(test)]
mod tests {
    use super::super::super::super::product::fixture_receipt;
    use super::super::super::roles::fixture;
    use super::super::tests::point;
    use super::*;
    use crate::typed::{AddressBinding, BoundAt, Meta};
    use chain_tx::{ids::NETWORK_ID_CHAIN_1 as NET, wave_ops::origin};

    struct Case {
        clock: Schedule,
        d: Domain,
        seal: Seal,
        parent: (SignedBlockHeader, StateCommitment),
        crossing: (SignedBlockHeader, StateCommitment),
        state: State,
        after: State,
        lists: Arc<HeldLists>,
        who: B32,
    }

    impl Case {
        fn new() -> Self {
            let (clock, slot) = super::super::tests::clock();
            assert!(clock.check().is_empty());
            let opens = clock.slot_start_ms(slot).unwrap();
            let closes = clock.slot_start_ms(slot + 1).unwrap() - 1;
            let who = keccak256(b"retention voter");
            let group = keccak256(b"retention group");
            let policy =
                ClosePolicy { terms: keccak256(b"retention terms"), exclude_shared: false, exclude_champions: false };
            let d = Domain {
                network: NET,
                action: keccak256(b"retention action"),
                policy: policy.commitment(),
                plan: keccak256(b"retention plan"),
                kind: 1,
                mode: 3,
                quorum_bps: 500,
                ranked: vec![keccak256(b"first"), keccak256(b"second")],
                binding: Binding {
                    champion: keccak256(b"retention champion"),
                    version: 1,
                    source: keccak256(b"retention source"),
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

            let ticket = keccak256(b"retention opening");
            fixture_receipt(&mut state, &d, &ticket).unwrap();
            let parent = point(&clock, slot, 42, keccak256(b"before opening"), &state);
            let mut after = state.fork();
            // TDH and membership both change during the crossing block.
            lists.insert(10, vec![], vec![]).unwrap();
            let next = lists.roots(10).unwrap();
            typed::put(&mut after, &keys::tdh_day(10), &next.tdh_day()).unwrap();
            typed::put(&mut after, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
            typed::put(&mut after, &keys::group(&group), &Group { version: 2, ..g }).unwrap();
            typed::put(
                &mut after,
                &keys::group_def(&group, 2),
                &GroupDef { predicate_mode: group::LIST_ONLY, ..Default::default() },
            )
            .unwrap();
            let crossing = point(&clock, slot + 3, 43, parent.0.block_root(), &after);
            let seal = Seal {
                parent: parent.0.block_root(),
                crossing: crossing.0.block_root(),
                ordinal: 0,
                ticket,
                placement: Placement::Parent,
                profile: parent.1.rule_schedule_root,
                rules: 19,
                policy,
                group,
                version: 1,
                crossing_slack: 2,
                first: slot + 4,
                paid: false,
            };
            Self { clock, d, seal, parent, crossing, state, after, lists: Arc::new(lists), who }
        }

        fn frame(&self) -> Frame<'_> {
            Frame {
                tip: self.crossing.0.block_root(),
                schedule: &self.clock,
                parent: Point { header: &self.parent.0, fields: &self.parent.1 },
                crossing: Point { header: &self.crossing.0, fields: &self.crossing.1 },
                parent_state: &self.state,
                crossing_state: &self.after,
                before_transactions: None,
                lists: &self.lists,
            }
        }

        fn roles(&self, exclude: bool) -> VerifiedRoles {
            let ctx = context(&self.d, &self.seal, &self.frame(), &Meter::unlimited()).unwrap();
            fixture(&self.d, &self.state, ctx, &[(self.who, exclude)]).unwrap()
        }

        fn save(&self, roles: &VerifiedRoles) -> (State, B32) {
            let mut side = State::new();
            let mut delta = Overlay::new(&side);
            let first = retain(&mut delta, &self.d, &self.seal, &self.frame(), roles, &Meter::unlimited()).unwrap();
            assert_eq!(delta.diff().len(), 1);
            let prepared = delta.prepare().unwrap();
            side.commit(prepared).unwrap();
            (side, first.cut())
        }
    }

    #[test]
    fn ordinary_count_after_congestion_uses_only_the_last_timely_state() {
        let mut c = Case::new();
        let slot = c.parent.0.slot;
        let late = c.clock.slot_at_ms(c.d.binding.expires).unwrap() + 500;
        // The crossing is after PAY expiry and after TDH and group changes.
        c.crossing = point(&c.clock, late, 43, c.seal.parent, &c.after);
        c.seal.crossing = c.crossing.0.block_root();
        c.seal.crossing_slack = 0;
        c.seal.first = slot + 2;
        c.seal.paid = true;
        let before = (c.state.roots(), c.after.roots());
        let roles = c.roles(false);
        let meter = Meter::unlimited();
        let pin = rebuild(&c.d, &c.seal, &c.frame(), &roles, &meter).unwrap();
        let view = pin.view(&meter).unwrap();
        assert_eq!(view.weight(view.ledger(), &pin.cut(), &c.who), Ok(Some(37)));
        assert_eq!(pin.proof.day, 9);
        assert_eq!(pin.proof.version, 1);
        assert_eq!(pin.proof.direction, Direction::Parent);
        assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 2);
        assert!(pin.proof.crossing_ms > c.d.binding.expires);
        let replay = rebuild(&c.d, &c.seal, &c.frame(), &c.roles(false), &meter).unwrap();
        assert_eq!(replay.cut(), pin.cut());
        assert_eq!((c.state.roots(), c.after.roots()), before);

        let mut invalid = c.seal;
        invalid.first += 1;
        assert!(context(&c.d, &invalid, &c.frame(), &meter).is_err());
        invalid.crossing_slack = 1;
        assert!(context(&c.d, &invalid, &c.frame(), &meter).is_err());
        let (app, registration) = c.state.roots();
        let injected = Seal { placement: Placement::BeforeTransactions { app, registration }, ..c.seal };
        let prefix = Frame { before_transactions: Some(&c.state), ..c.frame() };
        assert!(context(&c.d, &injected, &prefix, &meter).is_err());
        // A different accepted successor is a different branch, even
        // when its state happens to be byte-identical.
        c.crossing = point(&c.clock, late + 1, 43, c.seal.parent, &c.after);
        c.seal.crossing = c.crossing.0.block_root();
        assert!(rebuild(&c.d, &c.seal, &c.frame(), &roles, &meter).is_err());
    }

    // Use actual sticky grant/receipt records and a typed duty book.
    // Committee authorization of the opening is tested at the wire boundary.
    fn issued_at_switch(extra: u64) -> Case {
        use crate::handlers::champion_governance::authority_history as duties;
        use crate::typed::ChampionRelease;
        let mut c = Case::new();
        // The parent sits as far into the rule version before the switch as
        // the case's parent sits into row 19's.
        let row19 = c.clock.activated(c.parent.0.slot).last().unwrap().activation_slot;
        let slot = rules_switch(&mut c.clock, c.parent.0.slot, 1);
        let held = c.clock.activated(slot - 1).last().unwrap().clone();
        let at = held.activation_slot + (c.parent.0.slot - row19);
        let start = held.activation_time_ms;
        let (d, t, receipt) = super::super::super::super::product::install_example(&mut c.state, 2, NET, start);
        assert_eq!(c.clock.slot_start_ms(slot), Some(d.binding.closes));
        let release = ChampionRelease { slot: 5, time_ms: start - 1 };
        let champion = d.binding.champion;
        duties::release(&mut c.state, &NET, &champion, &release).unwrap();
        typed::put(&mut c.state, &keys::champion_release(&champion), &release).unwrap();
        let other = [47; 32];
        duties::admit_all(&mut c.state, &NET, &champion, &other, &[(c.who, ZERO32)], start).unwrap();
        duties::winner(&mut c.state, &NET, &champion, &other, d.binding.closes + extra).unwrap();
        let policy = ClosePolicy {
            terms: t.document(&NET, &[4; 32], &[3; 32], &[5; 32], 100, 400).unwrap(),
            exclude_shared: true,
            exclude_champions: true,
        };
        assert_eq!(policy.commitment(), d.policy);
        let id = digest(&d).unwrap();
        c.lists = voter_fixture(&mut c.state, c.who, [61; 20], t.group, t.version, start);
        write(&mut c.state, &key(&id), &d.binding.bytes()).unwrap();
        let counter = Counter { count: 1, digest: id, options: 2 };
        c.state.set(&pending(&id), counter.bytes().to_vec()).unwrap();
        let mark = Marker::checked(2, start, &d).unwrap();
        c.state.set(&voted(&id, &c.who), mark.bytes().to_vec()).unwrap();
        c.parent = point(&c.clock, at, 42, c.parent.0.parent_root, &c.state);
        // The parent carries the rule version in force at its slot.
        c.parent.1.rule_version = held.rule_version;
        c.parent.0.rule_version = held.rule_version;
        c.parent.0.state_commitment = c.parent.1.hash();
        c.after = c.state.fork();
        duties::discharge(&mut c.after, &NET, &champion, &other).unwrap();
        c.crossing = point(&c.clock, slot, 43, c.parent.0.block_root(), &c.after);
        c.crossing.1.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        c.crossing.0.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        c.crossing.0.state_commitment = c.crossing.1.hash();
        let (app, registration) = c.state.roots();
        c.seal = Seal {
            parent: c.parent.0.block_root(),
            crossing: c.crossing.0.block_root(),
            ordinal: 0,
            ticket: receipt,
            placement: Placement::BeforeTransactions { app, registration },
            profile: c.parent.1.rule_schedule_root,
            rules: held.rule_version,
            policy,
            group: t.group,
            version: t.version,
            crossing_slack: 0,
            first: slot + 1,
            paid: true,
        };
        c.d = d;
        c
    }

    #[test]
    fn paid_snapshot_selects_the_real_switch_prefix_and_applies_time_scoped_duties() {
        use super::super::super::roles::accepted;
        for (extra, weight) in [(0, Some(37)), (1, None)] {
            let c = issued_at_switch(extra);
            let prefix = Frame { before_transactions: Some(&c.state), ..c.frame() };
            let before = (c.state.roots(), c.after.roots());
            let meter = Meter::unlimited();
            let roles = accepted::issue(&c.d, &c.seal, &prefix, &meter).unwrap();
            let pin = rebuild(&c.d, &c.seal, &prefix, &roles, &meter).unwrap();
            assert_eq!(pin.proof.rules, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
            assert_eq!(u64::from(pin.proof.day), c.d.binding.opens / 86_400_000);
            assert_eq!(pin.proof.profile, c.crossing.1.rule_schedule_root);
            assert_ne!(pin.proof.profile, c.seal.profile);
            let view = pin.view(&meter).unwrap();
            assert_eq!(view.weight(view.ledger(), &pin.cut(), &c.who), Ok(weight));
            assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 2);
            let wrong = Seal { profile: pin.proof.profile, rules: pin.proof.rules, ..c.seal };
            assert!(accepted::issue(&c.d, &wrong, &prefix, &meter).is_err());
            let swapped = Frame { before_transactions: Some(&c.after), ..c.frame() };
            assert!(accepted::issue(&c.d, &c.seal, &swapped, &meter).is_err());
            assert!(accepted::issue(&c.d, &c.seal, &prefix, &Meter::new(1, 0, 0)).is_err());
            assert_eq!((c.state.roots(), c.after.roots()), before);
        }
    }

    #[test]
    fn paid_close_prior_to_a_rules_switch_keeps_the_accepted_parent() {
        let mut c = Case::new();
        let slot = rules_switch(&mut c.clock, c.parent.0.slot, 2);
        c.crossing = point(&c.clock, slot, 43, c.seal.parent, &c.after);
        c.crossing.1.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        c.crossing.0.rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        c.crossing.0.state_commitment = c.crossing.1.hash();
        c.seal.crossing = c.crossing.0.block_root();
        c.seal.crossing_slack = 0;
        c.seal.first = c.parent.0.slot + 2;
        c.seal.paid = true;
        let meter = Meter::unlimited();
        let pin = rebuild(&c.d, &c.seal, &c.frame(), &c.roles(false), &meter).unwrap();
        assert_eq!(pin.proof.rules, 19);
        assert_eq!(pin.proof.profile, c.parent.1.rule_schedule_root);
        assert_ne!(pin.proof.profile, c.crossing.1.rule_schedule_root);
        c.seal.profile = c.crossing.1.rule_schedule_root;
        assert!(context(&c.d, &c.seal, &c.frame(), &meter).is_err());
    }

    #[test]
    fn skipped_close_uses_the_exact_parent_then_replays_only_archived_rows() {
        let c = Case::new();
        let roles = c.roles(false);
        let before = (c.state.roots(), c.after.roots());
        let (saved, cut) = c.save(&roles);
        assert_eq!((c.state.roots(), c.after.roots()), before);
        // Rebuild from persisted entries, never from a cached Snapshot.
        let mut recovered = State::new();
        for (k, v) in saved.entries().unwrap() {
            recovered.set(&k, v).unwrap();
        }
        drop(saved);
        drop(roles);
        let replay = c.roles(false);
        let m = Meter::unlimited();
        let pinned = reopen(&recovered, &c.d, &c.seal, &c.frame(), &replay, &m).unwrap();
        assert_eq!(pinned.cut(), cut);
        let view = pinned.view(&m).unwrap();
        assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 2);
        assert_eq!(view.weight(view.ledger(), &cut, &c.who), Ok(Some(37)));
        assert_eq!(pinned.proof.day, 9);
        assert_eq!(pinned.proof.version, 1);
        assert_eq!(tdh::current_day(&c.after).unwrap().unwrap().day, 10);
        let mut duplicate = Overlay::new(&recovered);
        assert!(retain(&mut duplicate, &c.d, &c.seal, &c.frame(), &replay, &m).is_err());
        assert!(duplicate.diff().is_empty());
    }

    #[test]
    fn bounded_exclusions_survive_recovery_and_cannot_be_swapped_after_close() {
        use super::super::super::roles::accepted::sample;
        let c = Case::new();
        let meter = Meter::unlimited();
        let ctx = context(&c.d, &c.seal, &c.frame(), &meter).unwrap();
        let vote = digest(&c.d).unwrap();
        for recused in [false, true] {
            let original = sample(ctx, vote, c.who, recused);
            let (saved, cut) = c.save(&original);
            drop(original);
            let recovered = sample(ctx, vote, c.who, recused);
            let pin = reopen(&saved, &c.d, &c.seal, &c.frame(), &recovered, &meter).unwrap();
            assert_eq!(pin.cut(), cut);
            let view = pin.view(&meter).unwrap();
            assert_eq!(view.weight(view.ledger(), &cut, &c.who), Ok((!recused).then_some(37)));
            assert_eq!(view.ledger().row(1).unwrap().1.unwrap().choice, 2);
            let swapped = sample(ctx, vote, c.who, !recused);
            assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &swapped, &meter).is_err());
            let mut fork = saved.fork();
            let key = retained_key(&vote);
            let mut bytes = fork.get(&key).unwrap().unwrap();
            let n = bytes.len();
            bytes[n - 1] ^= 1;
            fork.set(&key, bytes).unwrap();
            assert!(reopen(&fork, &c.d, &c.seal, &c.frame(), &recovered, &meter).is_err());
        }
    }

    #[test]
    fn recovery_rejects_changed_ordinal_receipt_conflict_and_truncated_record() {
        let c = Case::new();
        let clear = c.roles(false);
        let (mut saved, _) = c.save(&clear);
        let meter = Meter::unlimited();
        for changed in [
            Seal { ordinal: 1, ..c.seal },
            Seal { ticket: keccak256(b"other receipt"), ..c.seal },
            Seal { version: 2, ..c.seal },
            Seal { profile: ZERO32, ..c.seal },
            Seal { rules: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..c.seal },
            Seal { crossing_slack: 3, first: c.seal.first + 1, ..c.seal },
        ] {
            assert!(reopen(&saved, &c.d, &changed, &c.frame(), &clear, &meter).is_err());
        }
        let recused = c.roles(true);
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &recused, &meter).is_err());
        let key = retained_key(&digest(&c.d).unwrap());
        let mut bytes = saved.get(&key).unwrap().unwrap();
        bytes.pop();
        saved.set(&key, bytes).unwrap();
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &clear, &meter).is_err());
        saved.delete(&key).unwrap();
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &clear, &meter).is_err());
    }

    #[test]
    fn an_accepted_sibling_still_cannot_replace_the_saved_close() {
        let mut c = Case::new();
        let original = c.roles(false);
        let (saved, _) = c.save(&original);
        c.crossing.0.body_root = keccak256(b"other committed sibling");
        let meter = Meter::unlimited();
        assert!(context(&c.d, &c.seal, &c.frame(), &meter).is_err());
        c.seal.crossing = c.crossing.0.block_root();
        let other = c.roles(false);
        assert_ne!(original.context(), other.context());
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &original, &meter).is_err());
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &other, &meter).is_err());
        let mut side = Overlay::new(&saved);
        assert!(retain(&mut side, &c.d, &c.seal, &c.frame(), &other, &meter).is_err());
        assert!(side.diff().is_empty());
    }

    #[test]
    fn reject_height_gaps_unfunded_misses_or_crossing_at_service() {
        let mut c = Case::new();
        let meter = Meter::unlimited();
        for bad in [
            Seal { first: c.seal.first - 1, ..c.seal },
            Seal { crossing_slack: 1, first: c.seal.first - 1, ..c.seal },
            Seal { crossing_slack: u64::MAX, ..c.seal },
        ] {
            assert!(context(&c.d, &bad, &c.frame(), &meter).is_err());
        }
        let base = c.parent.0.slot;
        for (slot, height, link) in [
            (base + 3, 44, c.seal.parent),
            (base + 3, 43, keccak256(b"wrong parent")),
            (base + 4, 43, c.seal.parent),
            (base, 43, c.seal.parent),
        ] {
            c.crossing = point(&c.clock, slot, height, link, &c.after);
            c.seal.crossing = c.crossing.0.block_root();
            assert!(context(&c.d, &c.seal, &c.frame(), &meter).is_err());
        }
        c.crossing = point(&c.clock, base + 1, 43, c.seal.parent, &c.after);
        c.seal.crossing = c.crossing.0.block_root();
        c.seal.crossing_slack = 0;
        c.seal.first = base + 2;
        assert!(context(&c.d, &c.seal, &c.frame(), &meter).is_ok());
        c.crossing.1.native_time += 1;
        c.crossing.0.state_commitment = c.crossing.1.hash();
        c.seal.crossing = c.crossing.0.block_root();
        assert!(context(&c.d, &c.seal, &c.frame(), &meter).is_err());
    }

    #[test]
    fn prefix_is_an_explicit_input_and_cannot_be_replaced_after_restart() {
        let c = Case::new();
        let (app, registration) = c.state.roots();
        let seal = Seal { placement: Placement::BeforeTransactions { app, registration }, ..c.seal };
        let meter = Meter::unlimited();
        assert!(context(&c.d, &seal, &c.frame(), &meter).is_err());
        let f = Frame { before_transactions: Some(&c.state), ..c.frame() };
        let ctx = context(&c.d, &seal, &f, &meter).unwrap();
        let roles = fixture(&c.d, &c.state, ctx, &[(c.who, false)]).unwrap();
        let old = c.roles(false);
        assert_ne!(old.context(), ctx);
        let mut saved = State::new();
        let mut side = Overlay::new(&saved);
        assert!(retain(&mut side, &c.d, &seal, &f, &old, &meter).is_err());
        assert!(side.diff().is_empty());
        let pin = retain(&mut side, &c.d, &seal, &f, &roles, &meter).unwrap();
        let prepared = side.prepare().unwrap();
        saved.commit(prepared).unwrap();
        assert_eq!(reopen(&saved, &c.d, &seal, &f, &roles, &meter).unwrap().cut(), pin.cut());
        let replacement = Frame { before_transactions: Some(&c.after), ..c.frame() };
        assert!(reopen(&saved, &c.d, &seal, &replacement, &roles, &meter).is_err());
        assert!(reopen(&saved, &c.d, &c.seal, &c.frame(), &old, &meter).is_err());
    }

    #[test]
    fn unverified_or_missing_inputs_and_exhaustion_leave_no_pending_writes() {
        let c = Case::new();
        let roles = c.roles(false);
        let store = State::new();
        let mut side = Overlay::new(&store);
        let missing = Arc::new(HeldLists::new());
        let sparse = c.state.witness(&Default::default());
        for frame in [
            Frame { parent_state: &sparse, ..c.frame() },
            Frame { crossing_state: &c.state, ..c.frame() },
            Frame { lists: &missing, ..c.frame() },
            Frame { tip: c.seal.parent, ..c.frame() },
        ] {
            assert!(retain(&mut side, &c.d, &c.seal, &frame, &roles, &Meter::unlimited()).is_err());
            assert!(side.diff().is_empty());
        }
        assert!(retain(&mut side, &c.d, &c.seal, &c.frame(), &roles, &Meter::new(0, 0, 0)).is_err());
        assert!(side.diff().is_empty());
    }
}
