//! The sync protocol: bootstrap, update validation and application
//! (consensus-specs Altair `light-client/sync-protocol.md` with the Capella,
//! Deneb and Electra modifications; Fulu changes nothing here).
//!
//! Deliberate departures from the specification, all fail-closed
//! (P27 section 3.2):
//!
//! - **2/3 or nothing.** An update with fewer than 342 of 512 signers is
//!   rejected outright, where the specification would still validate it
//!   and keep it as a candidate. Nothing is ever applied below 2/3.
//! - **No forced updates.** There is no `best_valid_update` and no
//!   `process_light_client_store_force_update`: an attested header is never
//!   treated as finalized, whatever the time since the last update.
//! - **No optimistic header.** The store follows finality only.
//! - **Unknown forks are errors.** Every header slot, the signature slot and
//!   the fork-version lookup must fall before the schedule's horizon
//!   ([`ForkSchedule::unknown_fork_epoch`]; on mainnet the earliest
//!   candidate date of the next fork) and at or after Altair.
//! - **Weak subjectivity.** A store whose finalized header is more than the
//!   schedule's weak-subjectivity period behind the current slot accepts no
//!   update ([`Error::WeakSubjectivityExpired`], P27 section 3.2 rule 5):
//!   the caller bootstraps again from a trusted root. The specification
//!   leaves this to the implementation.
//! - **Errors instead of silent no-ops** for updates that are not relevant
//!   ([`Error::NotRelevant`]); a valid update that changes nothing (an
//!   older finalized header) returns an [`UpdateEffect`] with no flag set.
//!
//! On any error the store is unchanged.

use alloc::vec;
use alloc::vec::Vec;

use crate::bls::BlsVerifier;
use crate::config::{
    compute_domain, compute_epoch_at_slot, compute_signing_root, compute_sync_committee_period_at_slot, Fork,
    ForkSchedule, DOMAIN_SYNC_COMMITTEE, GENESIS_SLOT,
};
use crate::error::{Error, Result};
use crate::ssz::{gindex_depth, gindex_subtree_index, is_valid_merkle_branch, is_valid_normalized_merkle_branch, ZERO};
use crate::types::{
    BlsPublicKey, Hash32, LightClientBootstrap, LightClientFinalityUpdate, LightClientHeader, LightClientUpdate, Root,
    Slot, SyncCommittee, SYNC_COMMITTEE_SIZE,
};

/// `FINALIZED_ROOT_GINDEX` (Altair through Deneb).
pub const FINALIZED_ROOT_GINDEX: u64 = 105;
/// `CURRENT_SYNC_COMMITTEE_GINDEX` (Altair through Deneb).
pub const CURRENT_SYNC_COMMITTEE_GINDEX: u64 = 54;
/// `NEXT_SYNC_COMMITTEE_GINDEX` (Altair through Deneb).
pub const NEXT_SYNC_COMMITTEE_GINDEX: u64 = 55;
/// `FINALIZED_ROOT_GINDEX_ELECTRA` (Electra and Fulu).
pub const FINALIZED_ROOT_GINDEX_ELECTRA: u64 = 169;
/// `CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA` (Electra and Fulu).
pub const CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA: u64 = 86;
/// `NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA` (Electra and Fulu).
pub const NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA: u64 = 87;
/// `EXECUTION_PAYLOAD_GINDEX` (Capella and later, within `BeaconBlockBody`).
pub const EXECUTION_PAYLOAD_GINDEX: u64 = 25;

/// The generalized indices a fork's light-client data is proved at, as
/// each fork's `sync-protocol.md` in consensus-specs gives them: in
/// `BeaconState`, the finalized checkpoint's root and the current and next
/// sync committees; in `BeaconBlockBody`, the execution payload, from
/// Capella (a header before it carries none). A branch to a gindex is
/// floor(log2(gindex)) nodes long, and the JSON decoder (`json`) reads each
/// branch at that length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gindices {
    /// `FINALIZED_ROOT_GINDEX` in the fork's form.
    pub finalized_root: u64,
    /// `CURRENT_SYNC_COMMITTEE_GINDEX` in the fork's form.
    pub current_sync_committee: u64,
    /// `NEXT_SYNC_COMMITTEE_GINDEX` in the fork's form.
    pub next_sync_committee: u64,
    /// `EXECUTION_PAYLOAD_GINDEX`, or `None` before Capella.
    pub execution: Option<u64>,
}

impl Gindices {
    /// The finality branch's length: floor(log2) of `finalized_root`.
    pub const fn finality_branch_len(&self) -> usize {
        gindex_depth(self.finalized_root) as usize
    }

    /// The current sync committee's branch length (a bootstrap's).
    pub const fn current_sync_committee_branch_len(&self) -> usize {
        gindex_depth(self.current_sync_committee) as usize
    }

    /// The next sync committee's branch length (an update's).
    pub const fn next_sync_committee_branch_len(&self) -> usize {
        gindex_depth(self.next_sync_committee) as usize
    }

    /// A header's execution branch length, or `None` before Capella.
    pub const fn execution_branch_len(&self) -> Option<usize> {
        match self.execution {
            Some(g) => Some(gindex_depth(g) as usize),
            None => None,
        }
    }
}

/// Each fork's [`Gindices`], the one table the branch lengths and the
/// `*_gindex_at_slot` lookups read. An exhaustive match with no default
/// arm: a fork added to [`Fork`] doesn't build until its indices are
/// written here, so no later fork silently takes an earlier one's (a
/// `>= Fork::Electra` test would give Gloas Electra's depths, where its
/// own are deeper). Phase 0 has no light-client protocol: an error.
pub fn gindices(fork: Fork) -> Result<Gindices> {
    const ALTAIR: Gindices = Gindices {
        finalized_root: FINALIZED_ROOT_GINDEX,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX,
        execution: None,
    };
    const CAPELLA: Gindices = Gindices { execution: Some(EXECUTION_PAYLOAD_GINDEX), ..ALTAIR };
    const ELECTRA: Gindices = Gindices {
        finalized_root: FINALIZED_ROOT_GINDEX_ELECTRA,
        current_sync_committee: CURRENT_SYNC_COMMITTEE_GINDEX_ELECTRA,
        next_sync_committee: NEXT_SYNC_COMMITTEE_GINDEX_ELECTRA,
        execution: Some(EXECUTION_PAYLOAD_GINDEX),
    };
    match fork {
        Fork::Phase0 => Err(Error::Decode("no light-client data before altair".into())),
        Fork::Altair | Fork::Bellatrix => Ok(ALTAIR),
        Fork::Capella | Fork::Deneb => Ok(CAPELLA),
        Fork::Electra | Fork::Fulu => Ok(ELECTRA),
    }
}

/// `finalized_root_gindex_at_slot`.
pub fn finalized_root_gindex_at_slot(schedule: &ForkSchedule, slot: Slot) -> Result<u64> {
    Ok(gindices(schedule.fork_at_slot(slot)?)?.finalized_root)
}

/// `current_sync_committee_gindex_at_slot`.
pub fn current_sync_committee_gindex_at_slot(schedule: &ForkSchedule, slot: Slot) -> Result<u64> {
    Ok(gindices(schedule.fork_at_slot(slot)?)?.current_sync_committee)
}

/// `next_sync_committee_gindex_at_slot`.
pub fn next_sync_committee_gindex_at_slot(schedule: &ForkSchedule, slot: Slot) -> Result<u64> {
    Ok(gindices(schedule.fork_at_slot(slot)?)?.next_sync_committee)
}

/// `get_lc_execution_root` (Deneb version): the root of the header's
/// execution payload header in the shape of the header's fork, or zero
/// before Capella.
pub fn get_lc_execution_root(schedule: &ForkSchedule, header: &LightClientHeader) -> Result<Root> {
    let fork = schedule.fork_at_slot(header.beacon.slot)?;
    Ok(if fork >= Fork::Deneb {
        header.execution.hash_tree_root_deneb()
    } else if fork >= Fork::Capella {
        header.execution.hash_tree_root_capella()
    } else {
        ZERO
    })
}

/// `is_valid_light_client_header` (Deneb version, unchanged in Electra and
/// Fulu), with the header's fork required to be known.
pub fn is_valid_light_client_header(schedule: &ForkSchedule, header: &LightClientHeader) -> Result<()> {
    let fork = schedule.fork_at_slot(header.beacon.slot)?;
    if fork < Fork::Deneb && (header.execution.blob_gas_used != 0 || header.execution.excess_blob_gas != 0) {
        return Err(Error::UnexpectedBlobGas);
    }
    // No execution gindex before Capella ([`gindices`]): no payload.
    let Some(gindex) = gindices(fork)?.execution else {
        if header.execution != crate::types::ExecutionPayloadHeader::empty() || header.execution_branch != [ZERO; 4] {
            return Err(Error::UnexpectedExecutionPayload);
        }
        return Ok(());
    };
    let leaf = get_lc_execution_root(schedule, header)?;
    if !is_valid_merkle_branch(
        &leaf,
        &header.execution_branch,
        gindex_depth(gindex),
        gindex_subtree_index(gindex),
        &header.beacon.body_root,
    ) {
        return Err(Error::InvalidExecutionBranch);
    }
    Ok(())
}

/// The light-client store: the latest finalized header and the sync
/// committees that sign for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Store {
    schedule: ForkSchedule,
    finalized_header: LightClientHeader,
    current_sync_committee: SyncCommittee,
    next_sync_committee: Option<SyncCommittee>,
}

impl Store {
    /// The fork schedule the store was bootstrapped with.
    pub fn schedule(&self) -> &ForkSchedule {
        &self.schedule
    }

    /// The latest finalized header. Its execution part has been proven
    /// against the beacon block body (Capella and later).
    pub fn finalized_header(&self) -> &LightClientHeader {
        &self.finalized_header
    }

    /// The sync committee of the finalized header's period.
    pub fn current_sync_committee(&self) -> &SyncCommittee {
        &self.current_sync_committee
    }

    /// The next period's sync committee, once learned.
    pub fn next_sync_committee(&self) -> Option<&SyncCommittee> {
        self.next_sync_committee.as_ref()
    }

    /// The sync-committee period of the finalized header.
    pub fn finalized_period(&self) -> u64 {
        compute_sync_committee_period_at_slot(self.finalized_header.beacon.slot)
    }

    /// P27 section 3.2 rule 5: whether the store may still continue at
    /// `current_slot`. It may while the current epoch is at most the
    /// finalized header's epoch plus the schedule's weak-subjectivity
    /// period; after that, [`Error::WeakSubjectivityExpired`], and only a
    /// new bootstrap from a trusted root continues. Every update checks it
    /// first.
    pub fn check_weak_subjectivity(&self, current_slot: Slot) -> Result<()> {
        let finalized_epoch = compute_epoch_at_slot(self.finalized_header.beacon.slot);
        let current_epoch = compute_epoch_at_slot(current_slot);
        if current_epoch.saturating_sub(finalized_epoch) > self.schedule.weak_subjectivity_period() {
            return Err(Error::WeakSubjectivityExpired { finalized_epoch, current_epoch });
        }
        Ok(())
    }
}

/// What a valid update changed in the store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UpdateEffect {
    /// The finalized header moved to a later slot.
    pub finalized_advanced: bool,
    /// The store learned the next period's sync committee.
    pub next_sync_committee_learned: bool,
    /// The store moved into the next period: the next committee became the
    /// current one.
    pub period_advanced: bool,
}

/// `initialize_light_client_store(trusted_block_root, bootstrap)`.
///
/// `trusted_block_root` must come from the caller's own trust anchor, never
/// from the server that supplied `bootstrap` (P27 section 3.2 rule 1). A
/// root older than the weak-subjectivity period gives a store that accepts
/// no update; [`Store::check_weak_subjectivity`] tells beforehand.
pub fn bootstrap_with_schedule(
    schedule: ForkSchedule,
    trusted_block_root: &Root,
    bootstrap: &LightClientBootstrap,
) -> Result<Store> {
    is_valid_light_client_header(&schedule, &bootstrap.header)?;
    if bootstrap.header.beacon.hash_tree_root() != *trusted_block_root {
        return Err(Error::TrustedRootMismatch);
    }
    let gindex = current_sync_committee_gindex_at_slot(&schedule, bootstrap.header.beacon.slot)?;
    if !is_valid_normalized_merkle_branch(
        &bootstrap.current_sync_committee.hash_tree_root(),
        &bootstrap.current_sync_committee_branch,
        gindex,
        &bootstrap.header.beacon.state_root,
    ) {
        return Err(Error::InvalidCurrentSyncCommitteeBranch);
    }
    Ok(Store {
        schedule,
        finalized_header: bootstrap.header.clone(),
        current_sync_committee: bootstrap.current_sync_committee.clone(),
        next_sync_committee: None,
    })
}

/// Whether `participants` of the 512 meet P27's threshold:
/// `participants * 3 >= 512 * 2`, at least 342.
pub const fn has_supermajority(participants: usize) -> bool {
    participants * 3 >= SYNC_COMMITTEE_SIZE * 2
}

/// `validate_light_client_update`, fail-closed. Does not modify the store.
pub fn validate_update(
    store: &Store,
    update: &LightClientUpdate,
    current_slot: Slot,
    genesis_validators_root: &Root,
    verifier: &impl BlsVerifier,
) -> Result<()> {
    let schedule = &store.schedule;

    // P27 section 3.2 rule 5: nothing continues a store that is too old.
    store.check_weak_subjectivity(current_slot)?;

    // P27 section 3.2 rule 2 (the specification asks for one participant).
    let participants = update.sync_aggregate.num_participants();
    if !has_supermajority(participants) {
        return Err(Error::InsufficientParticipation { participants });
    }

    // Verify the update does not skip a sync committee period.
    is_valid_light_client_header(schedule, &update.attested_header)?;
    let attested_slot = update.attested_header.beacon.slot;
    let finalized_slot = update.finalized_header.beacon.slot;
    if !(current_slot >= update.signature_slot
        && update.signature_slot > attested_slot
        && attested_slot >= finalized_slot)
    {
        return Err(Error::InvalidSlotOrder);
    }
    // The signature slot's own fork must be known too.
    schedule.fork_at_slot(update.signature_slot)?;
    let store_period = store.finalized_period();
    let signature_period = compute_sync_committee_period_at_slot(update.signature_slot);
    let follows = if store.next_sync_committee.is_some() {
        signature_period == store_period || signature_period == store_period + 1
    } else {
        signature_period == store_period
    };
    if !follows {
        return Err(Error::PeriodNotFollowing { store_period, update_period: signature_period });
    }

    // Verify the update is relevant.
    let attested_period = compute_sync_committee_period_at_slot(attested_slot);
    let update_has_next_sync_committee =
        store.next_sync_committee.is_none() && update.is_sync_committee_update() && attested_period == store_period;
    if !(attested_slot > store.finalized_header.beacon.slot || update_has_next_sync_committee) {
        return Err(Error::NotRelevant);
    }

    // Verify that the finality branch, if present, confirms the finalized
    // header as the finalized checkpoint root in the attested state.
    if !update.is_finality_update() {
        if update.finalized_header != LightClientHeader::empty() {
            return Err(Error::UnexpectedFinalizedHeader);
        }
    } else {
        let finalized_root = if finalized_slot == GENESIS_SLOT {
            if update.finalized_header != LightClientHeader::empty() {
                return Err(Error::UnexpectedFinalizedHeader);
            }
            ZERO
        } else {
            is_valid_light_client_header(schedule, &update.finalized_header)?;
            update.finalized_header.beacon.hash_tree_root()
        };
        let gindex = finalized_root_gindex_at_slot(schedule, attested_slot)?;
        if !is_valid_normalized_merkle_branch(
            &finalized_root,
            &update.finality_branch,
            gindex,
            &update.attested_header.beacon.state_root,
        ) {
            return Err(Error::InvalidFinalityBranch);
        }
    }

    // Verify that the next sync committee, if present, is the one in the
    // attested state.
    if !update.is_sync_committee_update() {
        if !update.next_sync_committee.is_empty() {
            return Err(Error::UnexpectedNextSyncCommittee);
        }
    } else {
        if attested_period == store_period {
            if let Some(known) = &store.next_sync_committee {
                if *known != update.next_sync_committee {
                    return Err(Error::NextSyncCommitteeMismatch);
                }
            }
        }
        let gindex = next_sync_committee_gindex_at_slot(schedule, attested_slot)?;
        if !is_valid_normalized_merkle_branch(
            &update.next_sync_committee.hash_tree_root(),
            &update.next_sync_committee_branch,
            gindex,
            &update.attested_header.beacon.state_root,
        ) {
            return Err(Error::InvalidNextSyncCommitteeBranch);
        }
    }

    // Verify the sync committee aggregate signature.
    let committee = if signature_period == store_period {
        &store.current_sync_committee
    } else {
        // Known: the period check above admits store_period + 1 only then.
        store
            .next_sync_committee
            .as_ref()
            .ok_or(Error::PeriodNotFollowing { store_period, update_period: signature_period })?
    };
    let participant_pubkeys: Vec<&BlsPublicKey> =
        committee.pubkeys.iter().enumerate().filter(|(i, _)| update.sync_aggregate.bit(*i)).map(|(_, k)| k).collect();
    let fork_version_slot = update.signature_slot.saturating_sub(1);
    let fork_version = schedule.compute_fork_version(compute_epoch_at_slot(fork_version_slot))?;
    let domain = compute_domain(DOMAIN_SYNC_COMMITTEE, fork_version, genesis_validators_root);
    let signing_root = compute_signing_root(&update.attested_header.beacon.hash_tree_root(), &domain);
    if !verifier.fast_aggregate_verify(
        &participant_pubkeys,
        &signing_root,
        &update.sync_aggregate.sync_committee_signature,
    ) {
        return Err(Error::InvalidSignature);
    }
    Ok(())
}

/// `apply_light_client_update`, with its assertion checked before any
/// change.
fn apply_update(store: &mut Store, update: &LightClientUpdate) -> Result<UpdateEffect> {
    let store_period = store.finalized_period();
    let update_finalized_period = compute_sync_committee_period_at_slot(update.finalized_header.beacon.slot);
    let mut effect = UpdateEffect::default();
    let next = if update.next_sync_committee.is_empty() { None } else { Some(update.next_sync_committee.clone()) };
    match store.next_sync_committee.take() {
        None => {
            if update_finalized_period != store_period {
                return Err(Error::FinalizedPeriodMismatch);
            }
            effect.next_sync_committee_learned = next.is_some();
            store.next_sync_committee = next;
        }
        Some(known_next) if update_finalized_period == store_period + 1 => {
            store.current_sync_committee = known_next;
            effect.next_sync_committee_learned = next.is_some();
            store.next_sync_committee = next;
            effect.period_advanced = true;
        }
        Some(known_next) => store.next_sync_committee = Some(known_next),
    }
    if update.finalized_header.beacon.slot > store.finalized_header.beacon.slot {
        store.finalized_header = update.finalized_header.clone();
        effect.finalized_advanced = true;
    }
    Ok(effect)
}

/// `process_light_client_update`, fail-closed: validates, then applies the
/// update when it finalizes a later header or the next sync committee.
pub fn process_update_with(
    store: &mut Store,
    update: &LightClientUpdate,
    current_slot: Slot,
    genesis_validators_root: &Root,
    verifier: &impl BlsVerifier,
) -> Result<UpdateEffect> {
    validate_update(store, update, current_slot, genesis_validators_root, verifier)?;
    let update_has_finalized_next_sync_committee = store.next_sync_committee.is_none()
        && update.is_sync_committee_update()
        && update.is_finality_update()
        && compute_sync_committee_period_at_slot(update.finalized_header.beacon.slot)
            == compute_sync_committee_period_at_slot(update.attested_header.beacon.slot);
    // Participation is at least 2/3: validate_update rejects anything less.
    if update.finalized_header.beacon.slot > store.finalized_header.beacon.slot
        || update_has_finalized_next_sync_committee
    {
        // Apply to a copy so that a failed assertion leaves the store as it was.
        let mut next = store.clone();
        let effect = apply_update(&mut next, update)?;
        *store = next;
        return Ok(effect);
    }
    Ok(UpdateEffect::default())
}

/// `process_light_client_finality_update`, fail-closed.
pub fn process_finality_update_with(
    store: &mut Store,
    finality_update: &LightClientFinalityUpdate,
    current_slot: Slot,
    genesis_validators_root: &Root,
    verifier: &impl BlsVerifier,
) -> Result<UpdateEffect> {
    let depth =
        gindex_depth(next_sync_committee_gindex_at_slot(&store.schedule, finality_update.attested_header.beacon.slot)?);
    let update = LightClientUpdate {
        attested_header: finality_update.attested_header.clone(),
        next_sync_committee: SyncCommittee::empty(),
        next_sync_committee_branch: vec![ZERO; depth as usize],
        finalized_header: finality_update.finalized_header.clone(),
        finality_branch: finality_update.finality_branch.clone(),
        sync_aggregate: finality_update.sync_aggregate.clone(),
        signature_slot: finality_update.signature_slot,
    };
    process_update_with(store, &update, current_slot, genesis_validators_root, verifier)
}

/// The finalized execution block: `(block_number, block_hash)` from the
/// store's finalized header, whose execution payload header was proven
/// against its beacon block body. [`Error::NoExecutionPayload`] before
/// Capella.
pub fn finalized_execution(store: &Store) -> Result<(u64, Hash32)> {
    let header = &store.finalized_header;
    if store.schedule.fork_at_slot(header.beacon.slot)? < Fork::Capella {
        return Err(Error::NoExecutionPayload);
    }
    Ok((header.execution.block_number, header.execution.block_hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_is_342_of_512() {
        assert!(!has_supermajority(341));
        assert!(has_supermajority(342));
        assert!(has_supermajority(512));
        assert!(!has_supermajority(0));
    }

    /// The one table: every fork's branch lengths are floor(log2) of its
    /// gindices (`u64::ilog2` here, not `gindex_depth`), as the specs give
    /// them: Altair to Deneb 6 nodes to the finalized root and 5 to each
    /// sync committee, Electra and Fulu 7 and 6; an execution branch of 4
    /// from Capella, the header type's, and none before. Phase 0 is an
    /// error.
    #[test]
    fn each_forks_branch_lengths_are_floor_log2_of_its_gindices() {
        assert!(matches!(gindices(Fork::Phase0), Err(Error::Decode(_))));
        for fork in Fork::ALL.into_iter().filter(|f| *f != Fork::Phase0) {
            let g = gindices(fork).unwrap();
            let name = fork.name();
            assert_eq!(g.finality_branch_len(), g.finalized_root.ilog2() as usize, "{name}");
            assert_eq!(g.current_sync_committee_branch_len(), g.current_sync_committee.ilog2() as usize, "{name}");
            assert_eq!(g.next_sync_committee_branch_len(), g.next_sync_committee.ilog2() as usize, "{name}");
            assert_eq!(g.execution_branch_len(), g.execution.map(|e| e.ilog2() as usize), "{name}");
            assert_eq!(g.execution.is_some(), fork >= Fork::Capella, "{name}");
            assert!(g.execution_branch_len().is_none_or(|n| n == crate::types::EXECUTION_BRANCH_LEN), "{name}");
        }
        let lens = |f: Fork| {
            let g = gindices(f).unwrap();
            (
                g.finality_branch_len(),
                g.current_sync_committee_branch_len(),
                g.next_sync_committee_branch_len(),
                g.execution_branch_len(),
            )
        };
        assert_eq!(lens(Fork::Altair), (6, 5, 5, None));
        assert_eq!(lens(Fork::Bellatrix), (6, 5, 5, None));
        assert_eq!(lens(Fork::Capella), (6, 5, 5, Some(4)));
        assert_eq!(lens(Fork::Deneb), (6, 5, 5, Some(4)));
        assert_eq!(lens(Fork::Electra), (7, 6, 6, Some(4)));
        assert_eq!(lens(Fork::Fulu), (7, 6, 6, Some(4)));
    }

    #[test]
    fn gindices_by_fork() {
        let s = ForkSchedule::mainnet();
        let deneb_slot = 364_031 * 32;
        let electra_slot = 364_032 * 32;
        assert_eq!(finalized_root_gindex_at_slot(&s, deneb_slot).unwrap(), 105);
        assert_eq!(finalized_root_gindex_at_slot(&s, electra_slot).unwrap(), 169);
        assert_eq!(current_sync_committee_gindex_at_slot(&s, deneb_slot).unwrap(), 54);
        assert_eq!(current_sync_committee_gindex_at_slot(&s, electra_slot).unwrap(), 86);
        assert_eq!(next_sync_committee_gindex_at_slot(&s, deneb_slot).unwrap(), 55);
        assert_eq!(next_sync_committee_gindex_at_slot(&s, electra_slot).unwrap(), 87);
        let h = s.with_unknown_fork_epoch(400_000);
        assert!(finalized_root_gindex_at_slot(&h, 400_000 * 32).is_err());
    }

    #[test]
    fn pre_capella_header_rules() {
        let s = ForkSchedule::mainnet();
        let mut h = LightClientHeader::empty();
        h.beacon.slot = 74_240 * 32; // Altair
        assert_eq!(is_valid_light_client_header(&s, &h), Ok(()));
        h.execution.block_number = 1;
        assert_eq!(is_valid_light_client_header(&s, &h), Err(Error::UnexpectedExecutionPayload));
        h.execution.block_number = 0;
        h.execution.blob_gas_used = 1;
        assert_eq!(is_valid_light_client_header(&s, &h), Err(Error::UnexpectedBlobGas));
        h.execution.blob_gas_used = 0;
        h.execution_branch[2] = [1; 32];
        assert_eq!(is_valid_light_client_header(&s, &h), Err(Error::UnexpectedExecutionPayload));
    }

    #[test]
    fn pre_altair_headers_are_an_unknown_fork() {
        // An empty phase 0 header has the shape of a valid Altair one, but
        // there is no light-client protocol before Altair.
        let s = ForkSchedule::mainnet();
        let mut h = LightClientHeader::empty();
        for slot in [0, 1, 74_240 * 32 - 1] {
            h.beacon.slot = slot;
            let epoch = slot / 32;
            assert_eq!(is_valid_light_client_header(&s, &h), Err(Error::UnknownFork { epoch }));
            assert_eq!(get_lc_execution_root(&s, &h), Err(Error::UnknownFork { epoch }));
            assert_eq!(finalized_root_gindex_at_slot(&s, slot), Err(Error::UnknownFork { epoch }));
            assert_eq!(current_sync_committee_gindex_at_slot(&s, slot), Err(Error::UnknownFork { epoch }));
        }
        h.beacon.slot = 74_240 * 32;
        assert_eq!(is_valid_light_client_header(&s, &h), Ok(()));
    }
}
