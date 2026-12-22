//! A pure Ethereum beacon light-client verifier: the finality anchor for
//! the validator's checked reads (the network D118, P53 section 11.2).
//!
//! It follows ethereum/consensus-specs' light-client sync protocol: Altair,
//! with the Capella execution payload header and execution branch, Deneb's
//! payload header fields, and Electra's generalized indices. Fulu, active on
//! mainnet since epoch 411392, changes nothing in it. Gloas is not scheduled
//! on mainnet (2026-10-14) and is not implemented: its data is an unknown
//! fork and fails. So does every slot from the first epoch of the earliest
//! reported Glamsterdam date, 2027-01-15 (epoch 502,988,
//! [`config::MAINNET_UNKNOWN_FORK_EPOCH`]), whatever its shape, and every
//! slot before Altair.
//!
//! The library does no I/O. The caller fetches bootstrap and update objects
//! (for example from a beacon node's REST API, decoded with the `json`
//! feature), supplies the current slot from its own clock and a trusted
//! checkpoint block root from its own anchor, and reads back the finalized
//! execution block:
//!
//! ```text
//! let mut store = bootstrap(&trusted_root, &bootstrap_data)?;
//! process_update(&mut store, &update, current_slot, &MAINNET_GENESIS_VALIDATORS_ROOT)?;   // per period
//! process_finality_update(&mut store, &finality, current_slot, &MAINNET_GENESIS_VALIDATORS_ROOT)?;
//! let (block_number, block_hash) = finalized_execution(&store)?;
//! ```
//!
//! It is fail-closed as P27 section 3.2 requires: at least 2/3 sync
//! committee participation for any update, no forced updates, each period's
//! next sync committee processed in sequence, unknown forks rejected, and
//! no update to a store older than the weak-subjectivity period (bootstrap
//! again instead). See [`sync`] for the exact departures from the
//! specification.
//!
//! Features: `blst` (default) verifies sync aggregates with blst; without it
//! the `*_with` functions take any [`BlsVerifier`], so a zkVM guest can use
//! its own BLS12-381. `json` (default) decodes the beacon API's JSON.

#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

extern crate alloc;

pub mod bls;
pub mod config;
pub mod error;
#[cfg(feature = "json")]
pub mod json;
pub mod ssz;
pub mod sync;
pub mod types;

pub use bls::BlsVerifier;
#[cfg(feature = "blst")]
pub use bls::BlstVerifier;
pub use config::{Fork, ForkSchedule, MAINNET_GENESIS_VALIDATORS_ROOT};
pub use error::{Error, Result};
pub use sync::{
    bootstrap_with_schedule, finalized_execution, process_finality_update_with, process_update_with, validate_update,
    Store, UpdateEffect,
};
pub use types::{
    BeaconBlockHeader, ExecutionPayloadHeader, Hash32, LightClientBootstrap, LightClientFinalityUpdate,
    LightClientHeader, LightClientUpdate, Root, Slot, SyncAggregate, SyncCommittee,
};

/// `initialize_light_client_store` on the mainnet fork schedule.
///
/// `trusted_block_root` must come from the caller's own anchor (native
/// state, a genesis checkpoint), never from the server that supplied
/// `bootstrap` (P27 section 3.2 rule 1).
pub fn bootstrap(trusted_block_root: &Root, bootstrap: &LightClientBootstrap) -> Result<Store> {
    bootstrap_with_schedule(ForkSchedule::mainnet(), trusted_block_root, bootstrap)
}

/// `process_light_client_update`, fail-closed, verifying the sync aggregate
/// with blst. On error the store is unchanged.
#[cfg(feature = "blst")]
pub fn process_update(
    store: &mut Store,
    update: &LightClientUpdate,
    current_slot: Slot,
    genesis_validators_root: &Root,
) -> Result<UpdateEffect> {
    process_update_with(store, update, current_slot, genesis_validators_root, &BlstVerifier)
}

/// `process_light_client_finality_update`, fail-closed, verifying the sync
/// aggregate with blst. On error the store is unchanged.
#[cfg(feature = "blst")]
pub fn process_finality_update(
    store: &mut Store,
    finality_update: &LightClientFinalityUpdate,
    current_slot: Slot,
    genesis_validators_root: &Root,
) -> Result<UpdateEffect> {
    process_finality_update_with(store, finality_update, current_slot, genesis_validators_root, &BlstVerifier)
}
