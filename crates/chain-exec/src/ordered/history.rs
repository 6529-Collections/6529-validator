//! Bind one checked transaction to the parent the block runner is executing.
//! This is a provisional selection, not permission to publish a block.
//! Only the normal end checks and parent commit can accept the result.
use super::{Frame, Numbered, Selection};
use crate::{fees::Timeline, Fail};
use chain_tx::{
    codes,
    envelope::Admitted,
    hash::{Abi, B32, ZERO32},
    schedule::schedule_root,
};
use std::collections::BTreeSet;

fn unavailable() -> Fail {
    Fail::field(codes::NOT_RELEASED, 0)
}

/// A fresh in-memory journal for one candidate. Binding checks the same
/// parent state and clock used at execution. It grants no operation on its own.
pub struct Lease<'a> {
    _history: &'a Timeline<'a>,
    journal: Journal,
}
impl<'a> Lease<'a> {
    pub fn bind(
        history: &'a Timeline<'a>,
        parent: &B32,
        height: u64,
        at_ms: u64,
        state: &chain_state::State,
        schedule: &chain_tx::schedule::Schedule,
        numbered: Option<&Numbered>,
    ) -> Result<Self, Fail> {
        if state.is_witness()
            || numbered.is_some_and(|n| !n.matches(state, height))
            || !history.bound(parent, height, at_ms, state, schedule)
        {
            return Err(unavailable());
        }
        let slot =
            schedule.slot_at_ms(at_ms).filter(|s| schedule.slot_start_ms(*s) == Some(at_ms)).ok_or_else(unavailable)?;
        Ok(Self {
            _history: history,
            journal: Journal {
                parent: *parent,
                height,
                slot,
                schedule: schedule_root(schedule.activated(slot)),
                position: None,
                numbered: numbered.copied(),
                generation: 0,
                armed: false,
                selection: None,
            },
        })
    }

    #[cfg(test)]
    fn timeline(&self) -> &'a Timeline<'a> {
        self._history
    }

    pub(crate) fn journal(&mut self) -> &mut Journal {
        &mut self.journal
    }
}

/// A runner holds this exclusively for one candidate, including a sibling
/// under verification. Do not serialize it. Restart reconstructs the parent
/// and replays the prefix with a fresh owner. The counter is local only.
pub(crate) struct Journal {
    parent: B32,
    height: u64,
    slot: u64,
    schedule: B32,
    position: Option<Previous>,
    numbered: Option<Numbered>,
    generation: u64,
    armed: bool,
    selection: Option<Selection>,
}

// Carry only the preceding protected position and its exact receipts,
// including failures. Move the prefix out on advance rather than cloning it.
struct Previous {
    branch: B32,
    tx: B32,
    prefix: Vec<(B32, crate::Executed)>,
}

/// A single use borrows the owner's selection until the opening ends.
/// There is no public constructor, clone or conversion from saved evidence.
#[must_use]
pub struct Current<'a> {
    selected: &'a mut Selection,
}

impl<'a> Current<'a> {
    pub(super) fn selected(self) -> Result<&'a mut Selection, Fail> {
        if self.selected.generation == 0 {
            return Err(unavailable());
        }
        Ok(self.selected)
    }
}

impl Journal {
    pub(super) fn numbered(&self) -> Option<Numbered> {
        self.numbered
    }

    /// Discard the old candidate before selecting another, even on overflow.
    /// Replaying the same body after a branch change is a new attempt.
    pub(crate) fn advance(&mut self) -> Result<u64, Fail> {
        self.armed = false;
        if let Some(last) = self.selection.take() {
            self.position = Some(Previous { branch: last.branch, tx: last.tx, prefix: last.prior });
        }
        self.generation = self.generation.checked_add(1).ok_or_else(unavailable)?;
        self.armed = true;
        Ok(self.generation)
    }

    /// Called inside the frame after admission. The runner has already
    /// checked the copy and the slot step and rejected any inadmissible item.
    /// Neither a grant nor a stored opening supplies the observed prefix.
    pub(crate) fn select<'a>(
        &'a mut self,
        history: &Timeline<'_>,
        observed: &Frame<'_>,
        target: &Admitted,
    ) -> Result<Current<'a>, Fail> {
        if !std::mem::take(&mut self.armed) {
            return Err(unavailable());
        }
        let selection = capture(self.generation, history, observed, target)?;
        if self.parent != selection.parent
            || self.height != selection.parent_height
            || self.slot != selection.to
            || self.schedule != selection.active_schedule
        {
            return Err(unavailable());
        }
        // A second opening from the same lease must extend this exact body
        // and include the preceding protected transaction at its wire index.
        if let Some(previous) = &self.position {
            if selection.branch != previous.branch
                || !selection.prior.starts_with(&previous.prefix)
                || selection.prior.get(previous.prefix.len()).map(|r| r.0) != Some(previous.tx)
            {
                return Err(unavailable());
            }
        }
        self.position = None;
        Ok(Current { selected: self.selection.insert(selection) })
    }
}

fn capture(generation: u64, history: &Timeline<'_>, f: &Frame<'_>, item: &Admitted) -> Result<Selection, Fail> {
    let parent = history.parent();
    let schedule = f.schedule;
    let at = schedule.slot_start_ms(f.to).ok_or_else(unavailable)?;
    let rules = schedule.rules_at(f.to).ok_or_else(unavailable)?;
    if f.base.is_witness()
        || f.from >= f.to
        || f.parent_height == u64::MAX
        || !history.bound(&f.parent, f.parent_height, at, f.base, schedule)
        || schedule.slot_start_ms(f.from) != Some(parent.time_ms)
        || parent.network != rules.network_id
        || item.tx.network_id != parent.network
        || !rules.joint_19()
        || !rules.accepts_rule_version(item.tx.header.rule_version)
        || item.tx.header.rule_version != rules.version
        || item.tx.tx_id().map_err(|_| unavailable())? != item.tx_id
        || [f.parent, f.body, f.txs, f.context, item.tx_id].contains(&ZERO32)
    {
        return Err(unavailable());
    }
    check_prefix(f, item.tx_id)?;
    let active_schedule = schedule_root(schedule.activated(f.to));
    let branch = Abi::tagged("6529.OrderedBranch.v1")
        .bytes32(&f.parent)
        .uint(f.parent_height.into())
        .bytes32(&active_schedule)
        .uint(f.from.into())
        .uint(f.to.into())
        .bytes32(&f.context)
        .bytes32(&f.body)
        .bytes32(&f.txs)
        .hash();
    // This is the checked slot step over the actual parent, before SYSTEM.
    // Neither the child's final roots nor a set of end writes identifies it.
    let anchor = f.base.prepare(f.slots.clone()).map_err(|_| unavailable())?;
    let (app, registration) = anchor.roots();
    let step = Abi::tagged("6529.OrderedSlotStep.v1")
        .bytes32(&branch)
        .uint((f.to - f.from).into())
        .bytes32(&app)
        .bytes32(&registration)
        .hash();
    Ok(Selection {
        generation,
        branch,
        parent: f.parent,
        parent_height: f.parent_height,
        from: f.from,
        to: f.to,
        body: f.body,
        txs: f.txs,
        context: f.context,
        active_schedule,
        step,
        slots: f.slots.clone(),
        prior: f.prior.to_vec(),
        prior_ru: f.prior_ru,
        anchor,
        item: f.item,
        tx: item.tx_id,
    })
}

fn check_prefix(f: &Frame<'_>, target: B32) -> Result<(), Fail> {
    if usize::from(f.item) != f.prior.len() {
        return Err(unavailable());
    }
    let mut seen = BTreeSet::from([target]);
    let mut charged = 0u64;
    // FAULTS already includes the earlier phases. Overlay::absorb extends
    // this map in wire order, including deletions and restored values.
    let mut writes = f.faults.clone();
    for (id, row) in f.prior {
        let fee = row.fee.as_ref().ok_or_else(unavailable)?;
        if *id == ZERO32
            || !seen.insert(*id)
            || (row.code == codes::OK && row.detail != 0)
            || (row.code != codes::OK && row.handler_bytes != 0)
            || fee.base.checked_add(fee.tip) != Some(fee.charge)
        {
            return Err(unavailable());
        }
        // A failed handler still pays and consumes its nonce. The fee
        // step can charge the cap rather than the work actually metered.
        charged = charged.checked_add(fee.ru_used).ok_or_else(unavailable)?;
        writes.extend(row.diff.clone());
    }
    if charged != f.prior_ru || &writes != f.entry {
        return Err(unavailable());
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::ffg::{ChainCheckpoint, Finality};
    use crate::handlers::standing::follow::retained::Archive;
    use crate::{
        fees::{ChampionFrame, Charge},
        system::SystemRun,
        typed, Executed,
    };
    use chain_state::StateCommitment;
    use chain_state::{keys, Diff, State};
    use chain_tx::{
        block::SignedBlockHeader,
        envelope::SignedTx,
        hash::list_root,
        ops::{Op, ProfileReplace},
        schedule::Schedule,
        TxHeader,
    };
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1 as NET,
        schedule::{decode_schedule_file, schedule_root},
    };

    fn step(
        schedule: &Schedule,
        state: &State,
        slot: u64,
        height: u64,
        prior: B32,
    ) -> (SignedBlockHeader, StateCommitment) {
        let (app_state_root, registration_root) = state.roots();
        let version = schedule.rules_at(slot).unwrap().version;
        let fields = StateCommitment {
            network_id: NET,
            rule_version: version,
            height,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            roster_root: [8; 32],
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..Default::default()
        };
        let header = SignedBlockHeader {
            network_id: NET,
            rule_version: version,
            height,
            slot,
            parent_root: prior,
            proposer_key_id: [1; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: list_root("6529.BodyRoot.v1", &[]),
            results_root: list_root("6529.TxResults.v1", &[]),
            body_bytes: 0,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        (header, fields)
    }

    fn with_frame(run: impl FnOnce(&Timeline<'_>, &mut Frame<'_>, &Admitted)) {
        let mut entries = decode_schedule_file(include_bytes!("../../../chain-node/release/schedule.bin")).unwrap();
        entries.retain(|e| e.rule_version <= 18);
        let last = entries.last().unwrap();
        let old = Schedule::new(entries.clone(), NET);
        let day = 86_400_000;
        let activation = last.activation_slot + day / u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
        entries.push(chain_tx::schedule::Entry::new(
            19,
            chain_tx::versions::entry_params(19).unwrap(),
            activation,
            last.activation_time_ms + day,
        ));
        let schedule = Schedule::new(entries, NET);
        assert!(schedule.check().is_empty());
        assert!(schedule.rules_at(activation).unwrap().joint_19());
        let epoch = schedule.epoch(schedule.entries().last().unwrap().activation_slot).unwrap() + 2;
        let end = schedule.epoch_first_slot(epoch).unwrap();
        let mut archive = Archive::new(&schedule).unwrap();
        let empty = State::new();
        let (h, f) = step(&schedule, &empty, activation - 1, 100, [7; 32]);
        let first = archive.append(&h, &f).unwrap();
        let (h1, f1) = step(&schedule, &empty, end - 3, 101, first.root);
        let one = archive.append(&h1, &f1).unwrap();
        // One skipped slot before the checkpoint.
        let (h2, f2) = step(&schedule, &empty, end - 1, 102, one.root);
        let two = archive.append(&h2, &f2).unwrap();
        let mut state = State::new();
        let marker = Finality { finalized: ChainCheckpoint { epoch, root: two.root }, ..Default::default() };
        typed::put(&mut state, &keys::finality(), &marker).unwrap();
        let (h3, f3) = step(&schedule, &state, end + 16, 103, two.root);
        let parent = archive.append(&h3, &f3).unwrap();
        let now = schedule.slot_start_ms(end + 17).unwrap();
        let frames = [
            ChampionFrame { header: &h1, sections: &[], items: &[] },
            ChampionFrame { header: &h2, sections: &[], items: &[] },
        ];

        archive.retain(Archive::witness(&h3, &f3, &state, &keys::finality()).unwrap()).unwrap();
        let v = archive.view(parent).unwrap();
        let t = Timeline::open(&v, parent, &state, now, activation, &frames).unwrap();

        let empty = Diff::new();
        let first = Diff::from([(keys::finality(), None)]);
        let last = Diff::from([(keys::finality(), Some(vec![3]))]);
        let prior = [([60; 32], receipt(codes::OK, 5, first)), ([61; 32], receipt(codes::FIELD_RULE, 7, last.clone()))];
        let ran = SystemRun::default();
        let mut f = Frame {
            base: &state,
            parent: parent.root,
            parent_height: parent.height,
            from: end + 16,
            to: end + 17,
            body: [2; 32],
            txs: [3; 32],
            context: [4; 32],
            item: 2,
            schedule: &schedule,
            slots: &empty,
            system: &empty,
            votes: &empty,
            auth: &empty,
            faults: &empty,
            ran: &ran,
            items_work: 0,
            archive: None,
            entry: &last,
            prior: &prior,
            prior_ru: 12,
        };
        let tx = item(schedule.rules_at(end + 17).unwrap().version);
        run(&t, &mut f, &tx);
    }
    fn fresh(timeline: &Timeline<'_>, f: &Frame<'_>) -> Journal {
        let at = f.schedule.slot_start_ms(f.to).unwrap();
        Lease::bind(timeline, &f.parent, f.parent_height, at, f.base, f.schedule, None).unwrap().journal
    }

    fn receipt(code: u16, ru: u64, diff: Diff) -> Executed {
        Executed {
            code,
            detail: 0,
            ru_used: ru,
            op_work: 0,
            envelope_bytes: 0,
            handler_bytes: 0,
            diff,
            fee: Some(Charge { ru_used: ru, base: 3, tip_room: 2, tip: 1, charge: 4, refund: 3 }),
        }
    }

    fn item(version: u32) -> Admitted {
        let op = Op::ProfileReplace(ProfileReplace { expected_version: 0, doc_cid: vec![1; 36] });
        let tx = SignedTx {
            network_id: NET,
            header: TxHeader {
                rule_version: version,
                principal: [10; 32],
                fee_mode: 3,
                key_type: 1,
                ..Default::default()
            },
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        Admitted { tx_id: tx.tx_id().unwrap(), tx, op, size: 0 }
    }

    #[test]
    fn retries_are_local_and_a_fork_cannot_reuse_an_opening() {
        with_frame(|timeline, frame, target| {
            let when = frame.schedule.slot_start_ms(frame.to).unwrap();
            assert!(Lease::bind(
                timeline,
                &frame.parent,
                frame.parent_height,
                when + 1,
                frame.base,
                frame.schedule,
                None
            )
            .is_err());
            let mut lease =
                Lease::bind(timeline, &frame.parent, frame.parent_height, when, frame.base, frame.schedule, None)
                    .unwrap();
            assert!(std::ptr::eq(lease.timeline(), timeline));
            let detached = frame.base.fork();
            assert!(Lease::bind(timeline, &frame.parent, frame.parent_height, when, &detached, frame.schedule, None)
                .is_err());
            let journal = lease.journal();
            assert!(journal.numbered().is_none());
            assert!(journal.select(timeline, frame, target).is_err());
            assert_eq!(journal.advance().unwrap(), 1);
            let first = journal.select(timeline, frame, target).unwrap().selected().unwrap();
            assert_eq!(first.generation, 1);
            assert!(frame.base.is_base_of(&first.anchor));
            assert_eq!(first.prior, frame.prior);
            assert_eq!(first.prior_ru, frame.prior_ru);
            assert_ne!(first.step, first.branch);
            let pins = (first.branch, first.step);
            assert!(journal.select(timeline, frame, target).is_err());
            let mut restart = fresh(timeline, frame);
            restart.advance().unwrap();
            let replay = restart.select(timeline, frame, target).unwrap().selected().unwrap();
            assert_eq!(pins, (replay.branch, replay.step));
            let body = frame.body;
            frame.body = [88; 32];
            assert_eq!(journal.advance().unwrap(), 2);
            assert!(journal.select(timeline, frame, target).is_err());
            let mut alternate = fresh(timeline, frame);
            alternate.advance().unwrap();
            let sibling = alternate.select(timeline, frame, target).unwrap().selected().unwrap();
            assert_ne!(pins.0, sibling.branch);
            assert_ne!(pins.1, sibling.step);
            frame.body = body;
            frame.context = [99; 32];
            journal.advance().unwrap();
            assert!(journal.select(timeline, frame, target).is_err());
            assert_ne!(capture(1, timeline, frame, target).unwrap().branch, pins.0);
            journal.generation = u64::MAX;
            assert!(journal.advance().is_err());
            assert!(journal.selection.is_none());
            assert!(journal.select(timeline, frame, target).is_err());
        });
    }

    #[test]
    fn later_openings_require_the_same_complete_prefix() {
        with_frame(|timeline, frame, target| {
            let mut next = target.clone();
            next.tx.header.principal = [11; 32];
            next.tx_id = next.tx.tx_id().unwrap();
            let mut rows = frame.prior.to_vec();
            rows.push((target.tx_id, receipt(codes::FIELD_RULE, 1, Diff::new())));
            let check = |rows: &[(B32, Executed)]| {
                let mut journal = fresh(timeline, frame);
                journal.advance().unwrap();
                journal.select(timeline, frame, target).unwrap().selected().unwrap();
                journal.advance().unwrap();
                let later = Frame { item: 3, prior_ru: 13, prior: rows, ..*frame };
                assert!(capture(2, timeline, &later, &next).is_ok());
                journal.select(timeline, &later, &next).is_ok()
            };
            assert!(check(&rows));
            rows[0].1.op_work += 1;
            assert!(!check(&rows));
            rows[0].1.op_work -= 1;
            rows[2].0 = [91; 32];
            assert!(!check(&rows));
        });
    }

    #[test]
    fn a_missing_parent_or_a_changed_clock_consumes_the_attempt() {
        with_frame(|timeline, frame, target| {
            let mut journal = fresh(timeline, frame);
            let mut stale = fresh(timeline, frame);
            stale.parent = [77; 32];
            stale.advance().unwrap();
            assert!(stale.select(timeline, frame, target).is_err());
            let parent = frame.parent;
            frame.parent = [25; 32];
            journal.advance().unwrap();
            assert!(journal.select(timeline, frame, target).is_err());
            frame.parent = parent;
            assert!(journal.select(timeline, frame, target).is_err());
            let old = item(target.tx.header.rule_version - 1);
            assert!(capture(1, timeline, frame, &old).is_err());
            let mut wrong = target.clone();
            wrong.tx_id = [88; 32];
            journal.advance().unwrap();
            assert!(journal.select(timeline, frame, &wrong).is_err());
            frame.from -= 1;
            assert!(capture(1, timeline, frame, target).is_err());
            frame.from += 1;
            frame.to += 1;
            assert!(capture(1, timeline, frame, target).is_err());
            frame.to -= 1;
            frame.parent_height += 1;
            assert!(capture(1, timeline, frame, target).is_err());
            frame.parent_height -= 1;
            assert!(capture(1, timeline, frame, target).is_ok());
        });
    }

    #[test]
    fn include_charged_failures_but_never_skip_a_receipt() {
        with_frame(|timeline, frame, target| {
            assert_ne!(frame.prior[1].1.code, codes::OK);
            let mut rows = frame.prior.to_vec();
            let bad = |rows: &[(B32, Executed)]| {
                let other = Frame { prior: rows, ..*frame };
                assert!(capture(1, timeline, &other, target).is_err());
            };
            bad(&rows[..1]);
            rows.swap(0, 1);
            bad(&rows);
            rows.swap(0, 1);
            rows[1].0 = rows[0].0;
            bad(&rows);
            rows[1].0 = target.tx_id;
            bad(&rows);
            rows[1].0 = ZERO32;
            bad(&rows);
            rows[1].0 = frame.prior[1].0;
            rows[1].1.handler_bytes = 1;
            bad(&rows);
            rows[1].1.handler_bytes = 0;
            rows[1].1.fee = None;
            bad(&rows);
            rows[1].1.fee = frame.prior[1].1.fee;
            rows[1].1.fee.as_mut().unwrap().ru_used = u64::MAX;
            bad(&rows);
            frame.prior_ru += 1;
            assert!(capture(1, timeline, frame, target).is_err());
        });
    }
}
