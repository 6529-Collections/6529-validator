//! Shared transport, digests and signer-state checks.
//!
//! Standalone analysis tools enable the default `analysis` feature to read
//! historical TDH uploads, verify their provenance and explain differences.
//! Validator builds disable it. No external comparison supplies weight, a
//! vote, a root or a certificate. The `http` feature adds a client for tools.

#![forbid(unsafe_code)]

#[cfg(feature = "analysis")]
pub mod api;
#[cfg(feature = "analysis")]
pub mod arweave;
pub mod blind;
#[cfg(feature = "analysis")]
pub mod class;
#[cfg(feature = "analysis")]
pub mod counters;
#[cfg(feature = "analysis")]
mod csv;
#[cfg(feature = "analysis")]
pub mod engine;
#[cfg(feature = "analysis")]
pub mod fetch;
#[cfg(feature = "analysis")]
pub mod fields;
pub mod hash;
#[cfg(feature = "http")]
pub mod http;
#[cfg(feature = "analysis")]
pub mod l1;
#[cfg(feature = "analysis")]
pub mod legacy;
#[cfg(feature = "analysis")]
pub mod movement;
#[cfg(feature = "analysis")]
pub mod notes;
#[cfg(feature = "analysis")]
pub mod number;
#[cfg(feature = "analysis")]
pub mod record;
#[cfg(feature = "analysis")]
pub mod report;
pub mod transport;
#[cfg(feature = "analysis")]
pub mod upload;

#[cfg(feature = "analysis")]
pub use arweave::ArweaveAddress;
pub use blind::{BlindError, BlindToken, KeyCycleState, KeyId, ObserverConfig, SignerStateView};
#[cfg(feature = "analysis")]
pub use class::{Cause, Class, Classification};
#[cfg(feature = "analysis")]
pub use engine::{compare, CompareError, CompareOptions, LiveInput, OurSnapshot};
#[cfg(feature = "analysis")]
pub use fetch::{ArweaveId, ArweaveSource, FetchedFile, Fetcher, Gateways, OpenedFile};
#[cfg(feature = "analysis")]
pub use report::{CompareResult, CompareStatus};
#[cfg(feature = "analysis")]
pub use upload::{Upload, UploadKind};
