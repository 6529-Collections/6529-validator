//! A champion creates its store in a committee-authorized act. Replay a
//! completed creation at its exact position. The outer result alone cannot
//! tell us which action ran, whether it was held, or which object it made.

use super::super::super::Store;
use super::super::{authority, store, Revision, DAY};
use super::{Archive, Check, Checkpoint, Creation, Inclusion, Need, Refusal, SignedBlockHeader, B32, ZERO32};
use chain_state::{keys, Diff, Overlay, State, StateView};
use chain_tx::{
    ids::object_id,
    schema::{Registry, Ty, Value},
    standing,
};

const CHAMPION_ACT: u16 = 0x1103;
const NUMBER_STORE: u8 = 15;
const MISSING: Refusal = Refusal::Unavailable(Need::Registration);

/// All identifiers here come from the executor. The two roots are the
/// pre-state of this action, including prior transactions and prior actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Position {
    pub(crate) parent: Checkpoint,
    pub(crate) block: Checkpoint,
    pub(crate) transaction_index: u32,
    pub(crate) action_index: u32,
    pub(crate) application: B32,
    pub(crate) registration: B32,
}

/// An authenticated, executed action. The transaction ID used for ObjectId
/// is whatever the execution receipt assigned to the inner operation. Never
/// infer it from the outer transaction, an index or the supplied store ID.
#[derive(Clone, PartialEq, Eq)]
pub struct Executed {
    pub(crate) position: Position,
    pub(crate) carrier: u16,
    pub(crate) carrier_id: B32,
    pub(crate) carrier_leaf: B32,
    pub(crate) operation: (u16, u16),
    pub(crate) transaction: B32,
    pub(crate) champion: B32,
    pub(crate) committee: [u8; 48],
    pub(crate) revision: Revision,
    pub(crate) body: Value,
}

/// The act executor, never the relayer, supplies this evidence. It must
/// have verified the actual committee, revision and signature under the
/// rules in force there, the exact body, and successful inner execution.
/// Return None for an unverified, unsuccessful or still pending action.
pub trait ExecutedActs {
    fn completed(&self, at: &Position) -> Option<Executed>;

    /// Look up the authenticated handoff at this exact pre-state, independently
    /// of the act. Reuse of the same public key does not imply the same term.
    fn revision(&self, at: &Position, champion: &B32, key: &[u8; 48]) -> Option<Revision>;
}

/// Replay inputs from the accepted block and the state directly before
/// this carried action. Neither is selected by the follow transaction.
#[derive(Clone, Copy)]
pub struct Carried<'a> {
    pub(crate) header: &'a SignedBlockHeader,
    pub(crate) before: &'a State,
    pub(crate) action_index: u32,
    pub(crate) proof: Inclusion<'a>,
}

fn read(view: &dyn StateView, key: &[u8]) -> Check<Option<Vec<u8>>> {
    view.get(key).map_err(|_| MISSING)
}

impl Executed {
    fn creation(&self, at: &Position) -> Check<Creation> {
        let bad = Refusal::Registration;
        if self.position != *at
            || self.carrier != CHAMPION_ACT
            || self.operation != (standing::CREATE, 1)
            || self.carrier_id == ZERO32
            || self.carrier_leaf == ZERO32
            || self.transaction == ZERO32
            || self.champion == ZERO32
            || self.revision.transcript == ZERO32
        {
            return Err(bad);
        }
        // Use the existing eight-field body schema. This is a carried action,
        // so it must not use the wallet-only admission path.
        let fields = standing::fields(standing::CREATE).ok_or(MISSING)?;
        let schema = Registry::with_structs(vec![("StoreCreate", fields)]);
        schema.encode_vec(&Ty::Struct("StoreCreate"), &self.body).map_err(|_| bad)?;
        let [cid, root, size, audit, public, follows, leaf, wake] = self.body.as_struct().ok_or(bad)? else {
            return Err(bad);
        };
        let cid = cid.as_bytes().ok_or(bad)?;
        let root = root.as_b32().ok_or(bad)?;
        let size = u64::try_from(size.as_uint().ok_or(bad)?).map_err(|_| bad)?;
        let mut version = (cid.len() as u32).to_be_bytes().to_vec();
        version.extend_from_slice(cid);
        version.extend(root);
        version.extend(size.to_be_bytes());
        let first = standing::frozen(&version).map_err(|_| Refusal::Version)?;
        let open_to_all = match public.as_uint() {
            Some(0) => false,
            Some(1) => true,
            _ => return Err(bad),
        };
        let leaf = leaf.as_b32().ok_or(bad)?;
        let wake = u64::try_from(wake.as_uint().ok_or(bad)?).map_err(|_| bad)?;
        if audit.as_uint() != Some(1) || follows.as_b32() != Some(self.champion) || leaf == ZERO32 {
            return Err(bad);
        }
        Ok(Creation {
            transaction: self.transaction,
            height: at.block.height,
            controller: self.champion,
            open_to_all,
            first,
            leaf,
            wake,
        })
    }
}

/// Compute the expected writes inside a disposable overlay. Nothing from
/// this module is applied to a state, even on success.
fn project(before: &State, id: &B32, creation: &Creation, time: u64) -> Check<(Diff, u64)> {
    let key = keys::principal(&creation.controller);
    store::daemon_record(&key, &read(before, &key)?.ok_or(Refusal::Unavailable(Need::Principal))?)?;
    if Store::load(before, id).map_err(|_| MISSING)?.is_some()
        || read(before, &keys::id_to_number(NUMBER_STORE, &ZERO32, id))?.is_some()
    {
        return Err(Refusal::Registration);
    }
    let missing = Refusal::Unavailable(Need::Number);
    let n = crate::numbers::next(before, NUMBER_STORE, &ZERO32).map_err(|_| missing)?;
    if read(before, &keys::number_to_id(NUMBER_STORE, &ZERO32, n))?.is_some() {
        return Err(Refusal::Registration);
    }
    let today = u32::try_from(time / DAY).map_err(|_| Refusal::Block)?;
    let mut change = Overlay::new(before);
    let mut store = Store::new(creation.controller, 1, creation.open_to_all, creation.first.clone(), today);
    store.following = Some((creation.leaf, creation.wake));
    store.save(&mut change, id).map_err(|_| MISSING)?;
    let assigned =
        crate::numbers::assign(&mut change, NUMBER_STORE, &ZERO32, id, creation.height).map_err(|_| missing)?;
    if assigned != n {
        return Err(Refusal::Registration);
    }
    Ok((change.into_diff(), n))
}

impl Archive<'_> {
    /// Record an executed STORE_CREATE only after its block was admitted.
    /// The current committee, a wallet, or an outer success without the
    /// inner receipt cannot stand in for the historical authorizer.
    pub fn keep_champion_creation(
        &mut self,
        input: Carried<'_>,
        acts: &dyn ExecutedActs,
        bls: &dyn crate::consensus::Bls,
    ) -> Check<B32> {
        self.capture(input, acts, bls, authority::prior_action_key)
    }

    #[cfg(test)]
    pub(in super::super) fn capture_fixture(
        &mut self,
        input: Carried<'_>,
        acts: &dyn ExecutedActs,
        bls: &dyn crate::consensus::Bls,
        key: [u8; 48],
    ) -> Check<B32> {
        self.capture(input, acts, bls, |_, _| Ok(key))
    }

    pub(super) fn capture(
        &mut self,
        input: Carried<'_>,
        acts: &dyn ExecutedActs,
        bls: &dyn crate::consensus::Bls,
        lookup: impl FnOnce(&State, &B32) -> Check<[u8; 48]>,
    ) -> Check<B32> {
        let Carried { header, before, action_index, proof } = input;
        let block = self.at(header.height).ok_or(Refusal::Block)?;
        let parent = self.at(header.height.checked_sub(1).ok_or(MISSING)?).ok_or(Refusal::Unavailable(Need::Parent))?;
        if header.try_encode().is_err() || block.root != header.block_root() || parent.root != header.parent_root {
            return Err(Refusal::Block);
        }
        if chain_tx::rules::joint_version(block.rule_version) != 19 {
            return Err(Refusal::Unavailable(Need::RuleVersion));
        }
        let (application, registration) = before.roots();
        let at = Position { parent, block, transaction_index: proof.index, action_index, application, registration };
        let action = acts.completed(&at).ok_or(MISSING)?;
        let creation = action.creation(&at)?;
        let key = lookup(before, &action.champion)?;
        if action.committee != key || !bls.decodes_pubkey(&key) {
            return Err(Refusal::Committee);
        }
        let revision = acts.revision(&at, &action.champion, &key).ok_or(Refusal::Unavailable(Need::Appointment))?;
        if revision != action.revision {
            return Err(Refusal::Committee);
        }
        proof.verify_leaf(header, action.carrier_leaf, &action.carrier_id)?;
        let id = object_id(&creation.transaction, 0, keys::family::STORE);
        let (writes, n) = project(before, &id, &creation, at.block.time_ms)?;
        let rows = self.proofs.get(&at.block.height).ok_or(MISSING)?;
        let committed = |key: &[u8]| rows.get(key).and_then(|p| p.proof.value.as_deref()).ok_or(MISSING);
        let expected = |key: &[u8]| writes.get(key).and_then(Option::as_deref).ok_or(MISSING);
        let store = keys::st_store(&id);
        // Later holdings can change the counters in this block. The version,
        // controller, initial leaf and wake must still match the creation.
        store::same_initial(&store, expected(&store)?, committed(&store)?, at.block.time_ms)?;
        let principal = keys::principal(&creation.controller);
        store::daemon_record(&principal, committed(&principal)?)?;
        for key in [keys::id_to_number(NUMBER_STORE, &ZERO32, &id), keys::number_to_id(NUMBER_STORE, &ZERO32, n)] {
            if committed(&key)? != expected(&key)? {
                return Err(Refusal::Registration);
            }
        }
        if self.creations.get(&id).is_some_and(|c| c != &creation) {
            return Err(Refusal::Registration);
        }
        self.creations.insert(id, creation);
        Ok(id)
    }
}
