//! A second implementation of Total Days Held (TDH) for comparison with
//! `tdh-core`. It computes the result and its commitments in memory. The
//! arithmetic uses integers to reproduce the required binary64 results.
//!
//! Follow the draft guide in `tools/tdhpage/calculation.md` alongside these modules.
//!
//! - [`decode`] reads transfer logs and delegation events.
//! - [`tdh::compute_cycle`] checks transaction order, log positions, decoded
//!   inputs and header times. It calculates balances and TDH after combining
//!   the movements of each token within a transaction.
//! - [`consolidation`] groups wallets from confirmed links. [`tdh::Grouping`]
//!   selects events through the cutoff, events through a fixed block or a
//!   supplied membership list. The last two use `tdh-v1.5`.
//! - [`cutoff`] works out the day, boundary, cutoff block and whole days.
//! - [`arith`] implements the rates, base, boost and rounding rules.
//! - [`registry`] contains the parameters and their hash.
//! - [`abi`] and [`tree`] handle field encoding, tagged hashes and trees.
//! - [`commit`] builds the export, token and roster trees and the cycle root.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod abi;
pub mod arith;
pub mod commit;
pub mod consolidation;
pub mod cutoff;
pub mod decode;
pub mod primitives;
pub mod registry;
pub mod tdh;
pub mod tree;
pub mod u256;

pub use primitives::{Address, B256};
pub use registry::{Registry, RULE_VERSION, RULE_VERSION_1_5};
pub use tdh::{compute_cycle, CycleInput, CycleResult, Grouping, InputInvalid};
pub use u256::U256;
