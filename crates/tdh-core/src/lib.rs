//! Compute Total Days Held (TDH) for one UTC day.
//!
//! The module map follows the numbered sections of the draft calculation
//! guide in `tools/tdhpage/calculation.md`. The version depends on the
//! source of wallet groups. With delegation events through the cutoff,
//! use `tdh-v1.4`. With a fixed block for links or supplied membership,
//! use `tdh-v1.5`.
//!
//! | Module | Calculation |
//! | --- | --- |
//! | [`registry`] | Contracts, burn addresses, rule parameters and registry hash (2, 3.4, 10) |
//! | [`decode`] | Transfer logs, delegation events, log positions and header order (3, 4.2, 6.1) |
//! | [`cycle`] | UTC day number, cutoff block and whole days (4) |
//! | [`eligibility`] | Editions, rates and seasons (5) |
//! | [`consolidation`] | Registration times, reciprocal links, grouping and identity keys (6) |
//! | [`holdings`] | Net changes per transaction, arrival times and wallet values (7) |
//! | [`arith`] | Integer arithmetic reproducing each binary64 rounding step (8) |
//! | [`scores`] | Record totals, boost, final TDH, daily rate and bounds (7.3, 8) |
//! | [`snapshot`] | Input order, wallet records, accounts and network totals (3, 7, 8) |
//! | [`keccak`] | Keccak-256 for the registry hash (10) |
//! | [`json`], [`vectors`] | Input format and expected results for the examples (11) |
//!
//! The files in `vectors/tdh` and `vectors/tdh-v15` cover calculations
//! and rejected inputs. The companion directories `vectors/tdh-no-vector`
//! and `vectors/tdh-v15-no-vector` check that a malformed file fails before
//! the runner tries to calculate a result.

#![forbid(unsafe_code)]
// Keep the original style allowances for the calculation modules.
#![allow(clippy::len_without_is_empty, clippy::needless_range_loop, clippy::useless_vec, clippy::unnecessary_sort_by, clippy::assertions_on_constants)]

pub mod arith;
pub mod bignum;
pub mod consolidation;
pub mod cycle;
pub mod decode;
pub mod eligibility;
pub mod holdings;
pub mod json;
pub mod keccak;
pub mod registry;
pub mod scores;
pub mod snapshot;
pub mod types;
pub mod vectors;

/// Rule version for delegation events through the cutoff block.
pub const RULE_VERSION: &str = "tdh-v1.4";
