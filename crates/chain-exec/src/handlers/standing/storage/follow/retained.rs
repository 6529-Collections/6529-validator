//! Keep the evidence for a follow as accepted blocks pass through replay.
//! The executor supplies the trusted parent independently. The reader
//! can keep a proof after the node has discarded the corresponding state.
//! A different fork, even at the same height, needs its own view.

use super::{
    Appointment, Check, Checkpoint, Creation, Execution, History, Need, Observation, Original, Refusal, B32, ZERO32,
};
use chain_state::{state::check_entry, State, StateCommitment, StateProof, StateView};
use chain_tx::{
    block::{SignedBlockHeader, HEADER_VERSION},
    schedule::{schedule_root, Schedule},
};
use std::collections::{btree_map::Entry, BTreeMap};

pub mod branch;
mod carried;
pub mod confirmed;
mod creation;
mod preview;

pub use carried::{Carried, Executed, ExecutedActs, Position};
pub use creation::Inclusion;
pub use preview::Committee;

/// Proofs and outcomes from one contiguous part of an accepted branch.
/// Populate during replay, outside transaction execution. Keeping a block
/// stores a checkpoint, not a copy of the state or the body.
pub struct Archive<'s> {
    schedule: &'s Schedule,
    points: Vec<Checkpoint>,
    proofs: BTreeMap<u64, BTreeMap<Vec<u8>, StateProof>>,
    creations: BTreeMap<B32, Creation>,
}

/// A checked archive between two borrows of the same schedule. It has
/// no wire representation and cannot produce a view while detached.
pub struct Staged {
    schedule: Schedule,
    points: Vec<Checkpoint>,
    proofs: BTreeMap<u64, BTreeMap<Vec<u8>, StateProof>>,
    creations: BTreeMap<B32, Creation>,
}

impl Staged {
    pub fn resume(self, schedule: &Schedule) -> Option<Archive<'_>> {
        let entries = self.schedule.entries();
        if entries != schedule.entries()
            || entries.iter().any(|e| self.schedule.rules_at(e.activation_slot) != schedule.rules_at(e.activation_slot))
        {
            return None;
        }
        Some(Archive { schedule, points: self.points, proofs: self.proofs, creations: self.creations })
    }
}

impl<'s> Archive<'s> {
    pub fn stage(self) -> Staged {
        Staged { schedule: self.schedule.clone(), points: self.points, proofs: self.proofs, creations: self.creations }
    }

    /// Use the executor's schedule. A log cannot designate its own rules.
    pub fn new(schedule: &'s Schedule) -> Check<Self> {
        if !schedule.check().is_empty() {
            return Err(Refusal::Unavailable(Need::RuleVersion));
        }
        Ok(Self { schedule, points: Vec::new(), proofs: BTreeMap::new(), creations: BTreeMap::new() })
    }

    fn at(&self, height: u64) -> Option<Checkpoint> {
        let i = height.checked_sub(self.points.first()?.height)?;
        self.points.get(usize::try_from(i).ok()?).copied()
    }

    /// Capture a witness while the state is available. A caller can also
    /// retain StateProof bytes independently and supply the decoded proof.
    pub fn witness(
        header: &SignedBlockHeader,
        fields: &StateCommitment,
        state: &State,
        key: &[u8],
    ) -> Check<StateProof> {
        if header.try_encode().is_err()
            || state.roots() != (fields.app_state_root, fields.registration_root)
            || fields.hash() != header.state_commitment
        {
            return Err(Refusal::Block);
        }
        Ok(StateProof {
            header_version: HEADER_VERSION,
            header_fields_hash: header.fields_hash(),
            fields: fields.clone(),
            proof: state.prove(key).map_err(|_| Refusal::Block)?,
        })
    }

    /// Headers must already have passed block validity. This checks their
    /// ancestry and commitments. It cannot authenticate a proposed header.
    pub fn append(&mut self, header: &SignedBlockHeader, fields: &StateCommitment) -> Check<Checkpoint> {
        let slot = header.slot;
        let schedule = self.schedule;
        let unknown = Refusal::Unavailable(Need::RuleVersion);
        let rules = schedule.rules_at(slot).ok_or(unknown)?;
        let entries = schedule.activated(slot);
        if entries.last().map(|e| e.rule_version) != Some(rules.version)
            || header.rule_version != rules.version
            || fields.rule_version != rules.version
            || schedule_root(entries) != fields.rule_schedule_root
        {
            return Err(unknown);
        }
        if rules.network_id == ZERO32
            || rules.network_id != fields.network_id
            || header.network_id != fields.network_id
            || schedule.slot_start_ms(slot) != Some(fields.native_time)
            || schedule.epoch(slot) != Some(fields.epoch)
            || fields.height != header.height
            || fields.hash() != header.state_commitment
            || header.try_encode().is_err()
        {
            return Err(Refusal::Block);
        }
        if let Some(last) = self.points.last() {
            if last.network != fields.network_id
                || header.parent_root != last.root
                || last.height.checked_add(1) != Some(header.height)
                || fields.native_time <= last.time_ms
            {
                return Err(Refusal::Block);
            }
        }
        let point = Checkpoint {
            network: fields.network_id,
            rule_version: fields.rule_version,
            height: fields.height,
            time_ms: fields.native_time,
            slot_ms: rules.slot_ms,
            root: header.block_root(),
        };
        self.points.push(point);
        Ok(point)
    }

    /// A proved absence is retained too. A missing entry is never a proof
    /// of absence. Conflicting or invalid data cannot replace a good proof.
    pub fn retain(&mut self, proof: StateProof) -> Check<()> {
        let fields = &proof.fields;
        let at = self.at(fields.height).ok_or(Refusal::Block)?;
        if proof.header_version != HEADER_VERSION
            || fields.network_id != at.network
            || fields.native_time != at.time_ms
            || fields.rule_version != at.rule_version
        {
            return Err(Refusal::Block);
        }
        check_entry(&proof.proof.state_key, proof.proof.value.as_deref()).map_err(|_| Refusal::Block)?;
        proof.verify(&at.root).map_err(|_| Refusal::Block)?;
        let rows = self.proofs.entry(at.height).or_default();
        match rows.entry(proof.proof.state_key.clone()) {
            Entry::Occupied(old) if old.get() != &proof => return Err(Refusal::Block),
            Entry::Occupied(_) => {}
            Entry::Vacant(place) => {
                place.insert(proof);
            }
        }
        Ok(())
    }

    /// Compare the complete tip to the executor's parent before any read.
    /// No further block can be appended while the view is borrowed.
    pub fn view(&self, parent: Checkpoint) -> Check<View<'_>> {
        if self.points.last() != Some(&parent) || parent.root == ZERO32 {
            return Err(Refusal::Unavailable(Need::Parent));
        }
        Ok(View {
            archive: self,
            parent,
            replay: None,
            proofs: None,
            terms: None,
            unavailable: std::sync::atomic::AtomicBool::new(false),
        })
    }
}

/// The signed wake and committee handoff need separate authentication.
/// Only an executor that has verified those protocols may supply this
/// interface. Missing or ambiguous facts must return None, including a
/// missing draw, roster, signed list, threshold, or interval of coverage.
/// A session grant, a list fingerprint or a current committee is insufficient.
pub trait CertifiedReplay {
    /// The first observation and the block root of the original posting.
    fn first(&self, parent: &Checkpoint, champion: &B32, wake: u64) -> Option<(B32, Original)>;
    /// The historical appointment and the root at which it was certified.
    fn appointment(&self, parent: &Checkpoint, at: &Checkpoint, champion: &B32) -> Option<(B32, Appointment)>;
}

/// Prove an exact key from an accepted post-state on demand. The view
/// authenticates each answer against its own checkpoint before returning it.
pub trait HistoricalProof {
    fn proof_at(&self, at: &Checkpoint, key: &[u8]) -> Option<StateProof>;
}

pub struct View<'a> {
    unavailable: std::sync::atomic::AtomicBool,
    proofs: Option<&'a dyn HistoricalProof>,
    terms: Option<&'a crate::fees::TermIndex>,
    archive: &'a Archive<'a>,
    parent: Checkpoint,
    replay: Option<&'a dyn CertifiedReplay>,
}

impl<'a> View<'a> {
    /// A trusted-checkpoint lookup could not be verified. The executor must
    /// stop before adopting the block, even if the consumer refused the item.
    pub fn proof_failure(&self) -> bool {
        self.unavailable.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn with_proofs(mut self, proofs: &'a dyn HistoricalProof) -> Self {
        self.proofs = Some(proofs);
        self
    }

    /// Attach only a sealed, full-state replay. The reader separately
    /// requires the exact authenticated tip before using any term.
    pub fn with_terms(mut self, terms: &'a crate::fees::TermIndex) -> Self {
        self.terms = Some(terms);
        self
    }

    pub(crate) fn terms(&self) -> Option<&'a crate::fees::TermIndex> {
        self.terms
    }

    pub(crate) fn accepted_schedule(&self) -> &'a Schedule {
        self.archive.schedule
    }

    /// Optional executor input. With no certified replay the archive can
    /// still answer historical state queries, never approve a follow.
    pub fn with_replay(mut self, replay: &'a dyn CertifiedReplay) -> Self {
        self.replay = Some(replay);
        self
    }

    /// Read against the actual overlay at this position in the block.
    /// The executor supplies the slot. The schedule determines the rules.
    pub fn read(
        &self,
        slot: u64,
        current: &dyn StateView,
        bls: &dyn crate::consensus::Bls,
        store: &B32,
        body: &[u8],
    ) -> Check<Observation> {
        super::read(&self.execution(slot, current, bls)?, store, body)
    }

    fn execution<'v>(
        &'v self,
        slot: u64,
        current: &'v dyn StateView,
        bls: &'v dyn crate::consensus::Bls,
    ) -> Check<Execution<'v>> {
        let schedule = self.archive.schedule;
        let rules = schedule.rules_at(slot).ok_or(Refusal::Unavailable(Need::RuleVersion))?;
        Ok(Execution {
            network: rules.network_id,
            rule_version: rules.version,
            time_ms: schedule.slot_start_ms(slot).ok_or(Refusal::Block)?,
            height: self.parent.height.checked_add(1).ok_or(Refusal::Block)?,
            parent: Some(self.parent),
            current,
            bls,
            history: self,
        })
    }

    fn row(&self, at: &Checkpoint, key: &[u8]) -> Option<&StateProof> {
        if self.archive.at(at.height)? != *at {
            return None;
        }
        self.archive.proofs.get(&at.height)?.get(key)
    }
}

impl History for View<'_> {
    fn checkpoint(&self, parent: &B32, height: u64) -> Option<Checkpoint> {
        if *parent != self.parent.root {
            return None;
        }
        self.archive.at(height)
    }

    fn height_at_or_before(&self, parent: &B32, time_ms: u64) -> Option<u64> {
        if *parent != self.parent.root || time_ms > self.parent.time_ms {
            return None;
        }
        let points = &self.archive.points;
        let count = points.partition_point(|p| p.time_ms <= time_ms);
        Some(points.get(count.checked_sub(1)?)?.height)
    }

    fn proof(&self, at: &Checkpoint, key: &[u8]) -> Option<StateProof> {
        if let Some(p) = self.row(at, key) {
            return Some(p.clone());
        }
        if self.archive.at(at.height)? != *at {
            return None;
        }
        check_entry(key, None).ok()?;
        let answer = self.proofs?.proof_at(at, key).filter(|p| {
            p.header_version == HEADER_VERSION
                && p.fields.network_id == at.network
                && p.fields.height == at.height
                && p.fields.native_time == at.time_ms
                && p.fields.rule_version == at.rule_version
                && p.proof.state_key == key
                && check_entry(key, p.proof.value.as_deref()).is_ok()
                && p.verify(&at.root).is_ok()
        });
        if answer.is_none() {
            self.unavailable.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        answer
    }

    fn accepted_creation(&self, parent: &B32, store: &B32) -> Option<Creation> {
        if *parent != self.parent.root {
            return None;
        }
        self.archive.creations.get(store).cloned()
    }

    fn original(&self, parent: &B32, champion: &B32, wake: u64) -> Option<Original> {
        if *parent != self.parent.root {
            return None;
        }
        let (posted, event) = self.replay?.first(&self.parent, champion, wake)?;
        if event.champion != *champion
            || event.wake != wake
            || event.start_height >= event.post_height
            || self.archive.at(event.start_height)?.root != event.start_root
            || self.archive.at(event.post_height)?.root != posted
        {
            return None;
        }
        Some(event)
    }

    fn certified_appointment(&self, parent: &B32, champion: &B32, height: u64) -> Option<Appointment> {
        let point = self.checkpoint(parent, height)?;
        let (root, value) = self.replay?.appointment(&self.parent, &point, champion)?;
        if root != point.root
            || value.champion != *champion
            || !(value.first_height..value.end_height).contains(&height)
        {
            return None;
        }
        Some(value)
    }
}
