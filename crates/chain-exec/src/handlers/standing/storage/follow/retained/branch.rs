//! Branch-local evidence captured while the accepted states still exist.
//! An executor supplies the chosen branch and the original verification
//! records. No local finality counter selects which state an operation sees.
//! On a reorganization rewind first, then replay the replacement blocks.

use super::super::{authenticate, authority, wire, Ledger, Revision};
use super::{
    confirmed::{AcceptedHistory, Confirmed},
    Appointment, Archive, BTreeMap, Carried, CertifiedReplay, Check, Checkpoint, Executed, ExecutedActs, Need,
    Original, Position, Refusal, Schedule, SignedBlockHeader, State, StateCommitment, StateView, View, B32, ZERO32,
};
use crate::consensus::Bls;
use chain_state::{keys, state::check_entry, RootClass, TreeProof};
use chain_tx::ids::object_id;

pub mod trial;

const NUMBER: u8 = 15;
const NO_ACTION: Refusal = Refusal::Unavailable(Need::Registration);

/// Header, commitment and post-state supplied together by the accepted
/// block executor. This adapter does not decide block validity.
#[derive(Clone, Copy)]
pub struct Accepted<'a> {
    pub header: &'a SignedBlockHeader,
    pub fields: &'a StateCommitment,
    pub state: &'a State,
}

/// Only canonical record keys. A proof at a Champion key can establish
/// that an old record is present without establishing a committee key.
#[derive(Clone, Copy)]
pub enum Record {
    Champion(B32),
    Store(B32),
    Freeze(B32),
    Anchor { minute: u32, poster: B32 },
}

impl Record {
    fn key(self) -> Check<Vec<u8>> {
        match self {
            Self::Champion(id) => Ok(keys::champion(&id)),
            Self::Store(id) => Ok(keys::st_store(&id)),
            Self::Freeze(id) => authority::freeze_key(&id),
            Self::Anchor { minute, poster } => authority::anchor_key(minute, &poster),
        }
    }
}

type Ordinal = (u64, u32, u32);

fn ordinal(p: &Position) -> Ordinal {
    (p.block.height, p.transaction_index, p.action_index)
}

/// Keep the exact six pre-action reads, including proved absences.
/// These roots are authenticated by the independently selected execution
/// position. They are not necessarily the predecessor's block-end roots.
#[derive(PartialEq, Eq)]
struct Action {
    executed: Executed,
    revision: Revision,
    before: [TreeProof; 6],
}

impl Action {
    fn seal(at: Position, state: &State, accepted: &dyn AcceptedHistory) -> Check<Self> {
        let confirmed = Confirmed(accepted);
        let executed = confirmed.completed(&at).ok_or(NO_ACTION)?;
        let revision = confirmed
            .revision(&at, &executed.champion, &executed.committee)
            .ok_or(Refusal::Unavailable(Need::Appointment))?;
        if executed.revision != revision || (at.application, at.registration) != state.roots() {
            return Err(Refusal::Committee);
        }
        let id = object_id(&executed.transaction, 0, keys::family::STORE);
        let next = crate::numbers::next(state, NUMBER, &ZERO32).map_err(|_| Refusal::Unavailable(Need::Number))?;
        let capture = |key: Vec<u8>| -> Check<TreeProof> {
            let proof = state.prove(&key).map_err(|_| NO_ACTION)?;
            if proof.state_key != key {
                return Err(Refusal::Block);
            }
            check_entry(&key, proof.value.as_deref()).map_err(|_| Refusal::Block)?;
            let root = match keys::class_of(&key) {
                RootClass::App => &at.application,
                RootClass::Registration => &at.registration,
            };
            proof.verify(root).map_err(|_| Refusal::Block)?;
            Ok(proof)
        };
        let before = [
            capture(keys::principal(&executed.champion))?,
            capture(keys::champion(&executed.champion))?,
            capture(keys::st_store(&id))?,
            capture(keys::number_counter(NUMBER, &ZERO32))?,
            capture(keys::id_to_number(NUMBER, &ZERO32, &id))?,
            capture(keys::number_to_id(NUMBER, &ZERO32, next))?,
        ];
        Ok(Self { executed, revision, before })
    }
}

// Seal the join once. Repeating a lookup against a moving source while
// checking the body would permit two different selected positions.
impl ExecutedActs for Action {
    fn completed(&self, at: &Position) -> Option<Executed> {
        (self.executed.position == *at).then(|| self.executed.clone())
    }

    fn revision(&self, at: &Position, champion: &B32, key: &[u8; 48]) -> Option<Revision> {
        (self.executed.position == *at && self.executed.champion == *champion && self.executed.committee == *key)
            .then_some(self.revision)
    }
}

/// The replay source is trusted only for the authenticated start and
/// appointments. The receiver checks the signed leaf and the state proofs.
#[derive(Clone, Copy)]
pub struct Incoming<'a> {
    pub parent: Checkpoint,
    pub slot: u64,
    pub current: &'a dyn StateView,
    pub replay: &'a dyn CertifiedReplay,
    pub body: &'a [u8],
    pub bls: &'a dyn Bls,
}

/// An executor's retained branch. The successful creation and its four
/// post-state proofs become visible together. Wake and appointment lookups
/// also require a successful historical check. Partial data never fills a gap.
pub struct Branch<'s> {
    archive: Archive<'s>,
    actions: BTreeMap<Ordinal, Action>,
    originals: BTreeMap<(B32, u64), (Checkpoint, Original)>,
    appointments: BTreeMap<(B32, u64), (Checkpoint, Appointment)>,
}

/// A preflight may already have verified an earlier wake. Keep those
/// openings with the archive so a proposal never rereads them from disk.
pub struct StagedBranch {
    archive: super::Staged,
    actions: BTreeMap<Ordinal, Action>,
    originals: BTreeMap<(B32, u64), (Checkpoint, Original)>,
    appointments: BTreeMap<(B32, u64), (Checkpoint, Appointment)>,
}

impl StagedBranch {
    pub fn resume(self, schedule: &Schedule) -> Option<Branch<'_>> {
        Some(Branch {
            archive: self.archive.resume(schedule)?,
            actions: self.actions,
            originals: self.originals,
            appointments: self.appointments,
        })
    }
}

impl<'s> Branch<'s> {
    pub fn into_staged(self) -> StagedBranch {
        StagedBranch {
            archive: self.archive.stage(),
            actions: self.actions,
            originals: self.originals,
            appointments: self.appointments,
        }
    }

    pub fn new(schedule: &'s Schedule) -> Check<Self> {
        Ok(Self {
            archive: Archive::new(schedule)?,
            actions: BTreeMap::new(),
            originals: BTreeMap::new(),
            appointments: BTreeMap::new(),
        })
    }

    pub fn append(&mut self, block: Accepted<'_>) -> Check<Checkpoint> {
        if block.state.roots() != (block.fields.app_state_root, block.fields.registration_root) {
            return Err(Refusal::Block);
        }
        self.archive.append(block.header, block.fields)
    }

    /// Capture when replay still has the original state. A missing family
    /// is unavailable even if the corresponding key would be absent.
    pub fn retain(&mut self, block: Accepted<'_>, record: Record) -> Check<()> {
        let key = record.key()?;
        let proof = Archive::witness(block.header, block.fields, block.state, &key)?;
        self.archive.retain(proof)
    }

    pub fn view(&self, parent: Checkpoint) -> Check<View<'_>> {
        Ok(self.archive.view(parent)?.with_replay(self))
    }

    /// Drop the discarded suffix, including observations authenticated on
    /// that suffix about an older block. Re-acquire them on the new branch.
    /// This is replay maintenance, never a scan during an operation.
    pub fn rewind(&mut self, parent: Checkpoint) -> Check<()> {
        if self.archive.at(parent.height) != Some(parent) {
            return Err(Refusal::Block);
        }
        let len = self.archive.points.partition_point(|p| p.height <= parent.height);
        self.archive.points.truncate(len);
        self.archive.proofs.retain(|h, _| *h <= parent.height);
        self.archive.creations.retain(|_, c| c.height <= parent.height);
        self.actions.retain(|(h, _, _), _| *h <= parent.height);
        self.originals.retain(|_, (source, _)| source.height <= parent.height);
        self.appointments.retain(|_, (source, _)| source.height <= parent.height);
        Ok(())
    }

    pub fn executed(&self, at: &Position) -> Option<&Executed> {
        let action = &self.actions.get(&ordinal(at))?.executed;
        (action.position == *at).then_some(action)
    }

    pub fn before(&self, at: &Position, key: &[u8]) -> Option<&TreeProof> {
        self.executed(at)?;
        self.actions.get(&ordinal(at))?.before.iter().find(|p| p.state_key == key)
    }

    /// Join the selected, executed 1103 action to the independently
    /// verified 1112 revision and the block's committed store and numbers.
    pub fn retain_creation(
        &mut self,
        block: Accepted<'_>,
        input: Carried<'_>,
        source: &dyn AcceptedHistory,
        bls: &dyn Bls,
    ) -> Check<B32> {
        self.stage(block, input, source, |pending, action| pending.keep_champion_creation(input, action, bls))
    }

    fn stage(
        &mut self,
        block: Accepted<'_>,
        input: Carried<'_>,
        source: &dyn AcceptedHistory,
        run: impl FnOnce(&mut Archive<'_>, &dyn ExecutedActs) -> Check<B32>,
    ) -> Check<B32> {
        let height = block.header.height;
        let point = self.archive.at(height).ok_or(Refusal::Block)?;
        let parent =
            self.archive.at(height.checked_sub(1).ok_or(NO_ACTION)?).ok_or(Refusal::Unavailable(Need::Parent))?;
        if input.header != block.header || block.header.try_encode().is_err() || block.header.block_root() != point.root
        {
            return Err(Refusal::Block);
        }
        let (application, registration) = input.before.roots();
        let at = Position {
            block: point,
            parent,
            application,
            registration,
            transaction_index: input.proof.index,
            action_index: input.action_index,
        };
        let action = Action::seal(at, input.before, source)?;
        let mut pending = Archive {
            schedule: self.archive.schedule,
            points: vec![parent, point],
            proofs: BTreeMap::new(),
            creations: BTreeMap::new(),
        };
        // Keys are from the validated position and pre-state, not from
        // the ordinal or a caller-selected store number.
        for index in [0, 2, 4, 5] {
            let key = &action.before[index].state_key;
            pending.retain(Archive::witness(block.header, block.fields, block.state, key)?)?;
        }
        let id = run(&mut pending, &action)?;
        let creation = pending.creations.remove(&id).ok_or(NO_ACTION)?;
        let rows = pending.proofs.remove(&height).ok_or(NO_ACTION)?;
        if let Some(existing) = self.archive.proofs.get(&height) {
            for (key, value) in &rows {
                if existing.get(key).is_some_and(|prev| prev != value) {
                    return Err(Refusal::Block);
                }
            }
        }
        if let Some(previous) = self.actions.get(&ordinal(&at)) {
            if previous != &action || self.archive.creations.get(&id) != Some(&creation) {
                return Err(Refusal::Registration);
            }
            return Ok(id);
        }
        if self.archive.creations.contains_key(&id) {
            return Err(Refusal::Registration);
        }
        self.archive.proofs.entry(height).or_default().extend(rows);
        self.archive.creations.insert(id, creation);
        self.actions.insert(ordinal(&at), action);
        Ok(id)
    }

    /// Capture the authenticated wake before a store is eligible to move.
    /// Reading the store later still repeats the signature, anchor, freeze
    /// and link checks against the actual execution point.
    pub fn retain_wake(&mut self, input: Incoming<'_>) -> Check<()> {
        self.certify(input, &authority::Canonical)
    }

    #[cfg(test)]
    pub(in super::super) fn certify_fixture(
        &mut self,
        input: Incoming<'_>,
        records: &impl authority::Records,
    ) -> Check<()> {
        self.certify(input, records)
    }

    #[cfg(test)]
    pub(in super::super) fn stage_fixture(
        &mut self,
        block: Accepted<'_>,
        input: Carried<'_>,
        source: &dyn AcceptedHistory,
        bls: &dyn Bls,
        key: [u8; 48],
    ) -> Check<B32> {
        self.stage(block, input, source, |pending, action| pending.capture_fixture(input, action, bls, key))
    }

    fn certify(&mut self, input: Incoming<'_>, records: &impl authority::Records) -> Check<()> {
        let Incoming { parent, slot, current, replay, body, bls } = input;
        let leaf = wire::parse(body)?;
        let view = self.archive.view(parent)?.with_replay(replay);
        let context = view.execution(slot, current, bls)?;
        let ledger = Ledger::open(&context)?;
        let origin = ledger.original(&leaf)?;
        let appointment = authenticate(&ledger, &leaf, &origin, records)?;
        let key = (leaf.champion, leaf.wake);
        if self.originals.get(&key).is_some_and(|(_, prev)| *prev != origin.original) {
            return Err(Refusal::Link);
        }
        let points = [(leaf.champion, origin.signed.height), (leaf.champion, origin.posted.height)];
        for point in points {
            if self.appointments.get(&point).is_some_and(|(_, prev)| *prev != appointment) {
                return Err(Refusal::Committee);
            }
        }
        self.originals.entry(key).or_insert((parent, origin.original));
        for point in points {
            self.appointments.entry(point).or_insert((parent, appointment));
        }
        Ok(())
    }
}

impl CertifiedReplay for Branch<'_> {
    fn first(&self, parent: &Checkpoint, champion: &B32, wake: u64) -> Option<(B32, Original)> {
        if self.archive.points.last()? != parent {
            return None;
        }
        let (source, event) = self.originals.get(&(*champion, wake))?;
        if self.archive.at(source.height)? != *source {
            return None;
        }
        Some((self.archive.at(event.post_height)?.root, *event))
    }

    fn appointment(&self, parent: &Checkpoint, at: &Checkpoint, champion: &B32) -> Option<(B32, Appointment)> {
        if self.archive.points.last()? != parent || self.archive.at(at.height)? != *at {
            return None;
        }
        let (source, appointment) = self.appointments.get(&(*champion, at.height))?;
        if self.archive.at(source.height)? != *source {
            return None;
        }
        Some((at.root, *appointment))
    }
}
