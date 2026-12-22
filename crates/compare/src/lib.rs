//! Comparison with 6529.io's TDH: validator v1's item 6 (the network D112),
//! specified by P53 §12 (the validator rules) with P38's discipline
//! (the comparison rules §2.1, §2.4, §2.6, §3.3, §3.5).
//!
//! The comparison is optional (D120) and diagnostic: 6529.io's values are
//! the object under test, never an input, and nothing here can change a
//! vote, a root or a certificate. The crate borrows our TDH v1.4 result and
//! returns a [`CompareResult`].
//!
//! | Module | What | Spec |
//! | --- | --- | --- |
//! | [`blind`] | The blind rule: live data for cycle `N` needs a [`BlindToken`], issued only when every key on the node voted or recorded NOT_SIGNED for `N` (or in an observer mode turned on explicitly), bound to the key set and checked again on every use; the API's current values on day `D` also need cycle `D` closed by every key (a LATE cycle otherwise has no L4) | P53 §12.1; P38 §2.1 |
//! | [`upload`], [`number`] | The dated consolidated and wallet uploads: columns, types, number forms; strict, crate-private parsers with typed errors | P38 §2.4, §2.6 |
//! | [`fetch`], [`arweave`], [`api`], `http` (feature) | A [`Fetcher`] trait, HTTPS only; Arweave ids, gateways, the uploader's signature and `data_root` checked, peer hashes compared, provenance recorded only by this code; a file's date column checked before it is parsed; the opt-in 6529.io API (listings, totals, rules, live values) behind the gate | P53 §12.2 |
//! | [`hash`] | SHA-256, SHA-384, Keccak-256, base64url | P53 §7.5 |
//! | [`fields`], [`record`] | Compared fields (exact equality), the BUG-15 fields (listed, not compared), alignment by P26 §6.5 key, record digests | P53 §12.3; P38 §2.4 |
//! | [`engine`], [`l1`], [`movement`], [`legacy`], [`notes`], [`class`] | The ladder each node runs: L0 cutoff (T2), L1 arithmetic, signed notes for L2 and L3 (imported under the cycle's token), T1 by the legacy order emulation, L4 timing (T6), the API totals, the Rules level; everything else class D and AL1 | P53 §12.4; P38 §3.3, §3.4 |
//! | [`counters`] | `TDH_CLEAN`: open D and C hold it; a release clears only the C it names | P53 §12.5; P38 §3.5 |
//! | [`report`] | [`CompareResult`]: what P53 §7.5's CompareReport needs | P53 §7.5 |
//!
//! Apart from the feature-gated `http` module, no module does network or
//! file I/O. Fetching goes through the caller's
//! [`Fetcher`]; the default build contains no HTTP client, and the `http`
//! feature adds `http::UreqFetcher` for opt-in and test use.

#![forbid(unsafe_code)]

pub mod api;
pub mod arweave;
pub mod blind;
pub mod class;
pub mod counters;
mod csv;
pub mod engine;
pub mod fetch;
pub mod fields;
pub mod hash;
#[cfg(feature = "http")]
pub mod http;
pub mod l1;
pub mod legacy;
pub mod movement;
pub mod notes;
pub mod number;
pub mod record;
pub mod report;
pub mod upload;

pub use arweave::ArweaveAddress;
pub use blind::{BlindError, BlindToken, KeyCycleState, KeyId, ObserverConfig, SignerStateView};
pub use class::{Cause, Class, Classification};
pub use engine::{compare, CompareError, CompareOptions, LiveInput, OurSnapshot};
pub use fetch::{ArweaveId, ArweaveSource, FetchedFile, Fetcher, Gateways, OpenedFile};
pub use report::{CompareResult, CompareStatus};
pub use upload::{Upload, UploadKind};
