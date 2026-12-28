//! Check a proposed store update against the current state and retained
//! history. Only the charged operation can advance the store.

use crate::consensus::{Bls, Counted};
use chain_state::StateView;
use chain_tx::{
    hash::{Abi, B32, ZERO32},
    standing::Version,
};

mod apply;
mod authority;
pub mod producer;
pub(crate) use apply::run;
pub use apply::Input;
mod history;
pub mod retained;
mod store;
mod wire;

use history::Ledger;
pub use history::{Appointment, Checkpoint, Creation, History, Original, Revision};

#[cfg(test)]
mod tests;

const DAY: u64 = 86_400_000;
const MINUTE: u64 = 60_000;

/// The caller can distinguish missing authority from an invalid leaf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need {
    Parent,
    RuleVersion,
    Store,
    Registration,
    Number,
    Principal,
    Original,
    Start,
    Appointment,
    CommitteeKey,
    Anchor,
    Freeze,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unavailable(Need),
    Block,
    Encoding,
    Version,
    Store,
    NotFollowing,
    Registration,
    TooSoon,
    Link,
    Stale,
    Committee,
    Anchor,
    Frozen,
}

type Check<T> = Result<T, Refusal>;

/// Supply the active execution context. The parent is the state immediately
/// before this block. Only the executor selects it and the history provider.
/// The current view includes all earlier transactions in this block.
pub struct Execution<'a> {
    pub network: B32,
    pub rule_version: u32,
    pub height: u64,
    pub time_ms: u64,
    pub parent: Option<Checkpoint>,
    pub current: &'a dyn StateView,
    pub history: &'a dyn History,
    pub bls: &'a dyn Bls,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub store: B32,
    pub version_sequence: u32,
    pub wake: u64,
    pub leaf: B32,
    pub minute: u32,
    pub revision: Revision,
    pub version: Version,
}

/// Read a canonical ST.6 body for the store selected by the caller. Missing
/// history is an error, including on networks without the required records.
pub fn read(execution: &Execution<'_>, store: &B32, body: &[u8]) -> Check<Observation> {
    observe(execution, store, body, &authority::Canonical)
}

fn observe(
    execution: &Execution<'_>,
    store: &B32,
    body: &[u8],
    records: &impl authority::Records,
) -> Check<Observation> {
    let leaf = wire::parse(body)?;
    if &leaf.store != store {
        return Err(Refusal::Store);
    }
    let ledger = Ledger::open(execution)?;
    let current = store::current(&ledger, &leaf)?;
    let created = store::registration(&ledger, &leaf, &current)?;
    let origin = ledger.original(&leaf)?;
    store::unchanged(&ledger, &leaf, &current, created, &origin)?;
    let appointment = authenticate(&ledger, &leaf, &origin, records)?;
    Ok(Observation {
        store: *store,
        version_sequence: current.sequence,
        wake: leaf.wake,
        leaf: leaf.hash,
        minute: leaf.minute,
        revision: appointment.revision,
        version: leaf.version,
    })
}

// A replay may preserve a wake before the minimum move interval has
// elapsed. This checks only its authority, never whether the store can move.
fn authenticate(
    ledger: &Ledger<'_>,
    leaf: &wire::Leaf<'_>,
    origin: &history::Origin,
    records: &impl authority::Records,
) -> Check<Appointment> {
    let execution = ledger.execution;
    let appointment = ledger.appointment(leaf, origin)?;
    let key = records.committee_key(ledger, leaf, origin)?;
    if key != appointment.key || !execution.bls.decodes_pubkey(&key) {
        return Err(Refusal::Committee);
    }
    // ST.6 signs the twelve-field leaf. The retained record, independent
    // of the submitted inclusion, supplies the minute and key revision.
    let digest = signed_leaf(&execution.network, leaf);
    if execution.bls.verify_counted(&digest, &[(&key, 1)], &leaf.signature) != Counted::Verifies {
        return Err(Refusal::Committee);
    }
    let posted = records.anchor(ledger, leaf, origin)?;
    let end = posted.verify(leaf, origin, execution.time_ms)?;
    // ST.6 checks the anchor before the freeze. An invalid path cannot
    // distinguish a frozen minute from any other minute.
    records.freeze(ledger, &leaf.champion, end)?;
    Ok(appointment)
}

fn signed_leaf(network: &B32, leaf: &wire::Leaf<'_>) -> B32 {
    Abi::tagged("6529.AI.SignedLeaf.v1").bytes32(network).bytes32(&leaf.champion).bytes32(&leaf.hash).hash()
}
