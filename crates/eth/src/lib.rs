//! Validator v1's Ethereum ingestion through checked reads (the network D118,
//! P53 §11, §17 crate `eth`): from servers that may lie to the canonical
//! cycle input that `tdh-core` computes on.
//!
//! | Module | Does | Source |
//! | --- | --- | --- |
//! | [`transport`] | The byte carrier, behind a trait (HTTP now, Tor later) | P53 §8.1, VA19 |
//! | `direct` | A direct call's root certificates (Mozilla's and the system's) and the system's HTTPS proxy (feature `http`) | B119 |
//! | [`rpc`], [`api`] | JSON-RPC: batching that shrinks when a server refuses its size, retries, bounded Retry-After, rate limits, a random mix of the healthy servers, failover; the methods | P27 §3.3, D154 |
//! | [`beacon`] | The beacon API's light-client routes | P27 §3.2 |
//! | [`anchor`] | The node's own light client, from a checked checkpoint to the freshest finalized execution block | P27 §3.2, P53 §11.2, VA12 |
//! | [`scan`] | Headers linked to the anchor (a walk that resumes); bloom or receipts per block; transactions for blocks with a log; the fork horizon | P52 §3.3, TP11, P27 §4.1, P53 §11.2 |
//! | [`era1`] | Pre-merge blocks from era1 files, against the pre-merge accumulator | P27 §3.5, P53 §11.4, EIP-7643 |
//! | [`cutoff`] | B_N, failing closed until B_N + 1 is final | P26 §4.2, P53 §2 |
//! | [`store`] | The crash-safe store and cursor | P53 §11.4 |
//! | [`floors`] | The Manifold claim adapter, `totalMax` proven at B_N, and the code of A_N | P26 §5.2, P27 §4.4, §5, P53 §11.3 |
//! | [`canonical`] | tdh-core's input; `logsRoot`, `historyRoot`, `floorsHash` | P53 §4.1, §4.4, §4.6 |
//! | [`history`] | Full check, the unchecked development mode, proof-anchored bundles, the network's agreement | P53 §4.6, §11.4, VA21, D130 |
//! | [`contracts`] | A_N, the floor contract and their code | P26 §2, P52 §3.2 |
//!
//! Nothing a server says is evidence until a check of `ethverify`,
//! `lightclient` or the pre-merge accumulator accepts it. A failed check is
//! UNAVAILABLE from that server and moves the request to the next; when
//! none passes, the node does not sign (P27 §6.1, P53 §11.1).
//!
//! Every value that stands for a passed check (a finalized anchor from the
//! light client, a cutoff witness, a checked segment, a floor record, a
//! cycle input of [`FullCheck`] history) can be made only inside this
//! crate, by that check.
//!
//! # A cycle, in order
//!
//! ```text
//! anchor   = LightClientAnchor::bootstrap(&beacon, &checkpoint, now)?.sync(&beacon, now)?;
//! era1::scan_dir(&mut store, &era1_dir, &accumulator, &cfg, HISTORY_START, MERGE_BLOCK - 1, ..)?; // once
//! scanner.scan(&mut store, &anchor, cursor + 1, anchor.number())?;     // as blocks finalize; resumes
//! prepared = canonical::prepare_checked(&store, day)?;                  // WAITING until B_N + 1 is scanned
//! floors   = floors::read_floors(&rpc, &schedule, &prepared)?;          // promptly: P53 VR5
//! input    = prepared.finish(floors)?;                                  // CanonicalInput<FullCheck>
//! output   = input.signable().compute()?;
//! report   = input.commitments();                                       // logsRoot, historyRoot, floorsHash
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod anchor;
pub mod api;
pub mod beacon;
pub mod canonical;
pub mod contracts;
pub mod cutoff;
#[cfg(feature = "http")]
pub mod direct;
pub mod era1;
mod error;
pub mod floors;
pub mod history;
mod mix;
pub mod rpc;
pub mod scan;
pub mod store;
pub mod transport;

pub use anchor::{AnchorSource, BeaconNetwork, CheckpointCheck, CheckpointConfig, FinalizedAnchor, LightClientAnchor};
pub use canonical::{
    CanonicalInput, CycleCommitments, HistoryCommitment, LogsCommitment, RecordedCutoff, SignableInput,
};
pub use error::{Error, Result};
pub use history::{FullCheck, HistoryMode, NetworkAgreed, ProofAnchored, Signable, UncheckedHistory};
pub use rpc::{Endpoint, RetryPolicy, RpcClient};
pub use scan::{Progress, ScanConfig, ScanReport, Scanner};
pub use store::{Agreement, AnchorKind, Boundary, IngestedLog, MemorySink, SegmentSink, Store};
#[cfg(feature = "http")]
pub use transport::{read_capped, HttpTransport};
pub use transport::{HttpReply, Transport};
