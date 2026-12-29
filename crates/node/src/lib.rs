//! The validator node (`docs/node/ARCHITECTURE.md`, "The node"): lane
//! node-core.
//!
//! | Module | Contents | P53 |
//! | --- | --- | --- |
//! | `node_api::sm::cycle` | The per-cycle state machine: states, events, the transition table | §2 |
//! | [`node`] | [`Node`]: the ports wired together, start-up, the jobs, [`Node::tick`] and [`Node::run`] | §2, §9, §10 |
//! | `driver` | One pass over every cycle: inputs, compute, signing, closing, certificates, outbox, comparison, evidence | §2, §5.6, §7-§10, §12, §13 |
//! | [`core`] | The node's state between passes: the books and one record per cycle | §6, §9 |
//! | [`inbound`] | Gossip verdicts and sync answers | §8.2-§8.4 |
//! | [`grantsync`] | Grants from sync answers, checked off the core lock; asking for unknown grants, bounded | §8.3, §8.4 |
//! | [`history`] | D130's peer queries: what peers serve, the bundle by pages | §8.3, D130 |
//! | [`store`] | [`FileStore`]: the [`node_api::Store`] on disk | §5.6, §8.3, §13.1 |
//! | [`books`] | The node-wide books on disk: grants, lease, the exclusion journal, alerts, settings | §6.2, §13.1 |
//! | [`signer`] | [`KeystoreSigner`]: EIP-2335 keystores and `keys::signer::SignerState` | §5.6 |
//! | [`reports`] | CycleReport and CompareReport bodies | §7.5 |
//! | [`labels`] | Location labels: tier 1 always, the rest by opt-in | §15.3 |
//! | [`compare`] | The blind gate's view of the signer state | §12 |
//! | [`devnet`] | A devnet's borrowed weights and groups | ARCHITECTURE.md "Devnet" |
//! | [`api`] | The [`node_api::StatusApi`] over the node's state | D120 |
//! | [`standing`] | The first cycle each grant counts in, and each key's standing | P53 §5.3 |
//! | [`updates`] | The release check's alerts: a newer release, an urgent one, an unsafe one, a deadline (`docs/releases-feed.md`) | P36 |
//! | [`sources`] | Who served a joining node its history: each machine's account, checked, and the status's words; this node's own statements | D156 |
//! | [`chain`] | What a node without its history checked of recent days, forward from a history checkpoint | D156, B93 |
//! | [`blocks`] | How far a scan of Ethereum blocks has got, and the time left at the rate measured | B82 |
//! | [`elsewhere`] | A key of this node seen signing on another machine: the evidence, the stop, the resume | §5.6, §13.1 |
//! | [`system_proxy`] | This computer's own proxy for the status: the app's word for Windows, else read here; never used by itself | B119 |
//! | `walk` | D130's asks of many peers or days at once: the signers of the days before the agreed one, a roster's grants | B101 |
//!
//! The roster, votes, certificates, reports and exclusion live in the
//! `protocol` crate; this crate keeps their state between cycles and feeds
//! them the node's inputs and protocol time.

#![forbid(unsafe_code)]

pub mod account;
pub mod alerts;
pub mod api;
pub mod backfill;
pub mod blocks;
pub mod books;
pub mod chain;
pub mod chain_days;
pub mod chain_engine;
pub mod compare;
pub mod core;
pub mod devnet;
pub mod devnet_chain;
mod driver;
pub mod elsewhere;
pub mod eth_horizon;
pub mod grant_watch;
pub mod grantsync;
pub mod history;
pub mod inbound;
pub mod labels;
pub mod members;
pub mod memory;
pub mod node;
pub mod other_keys;
pub mod reports;
mod ring;
pub mod signer;
pub mod sm;
pub mod sources;
pub mod stale_rule;
pub mod standing;
pub mod store;
pub mod system_proxy;
#[cfg(test)]
mod testnode;
pub mod updates;
mod walk;

pub use driver::{
    BEFORE_HISTORY, BEFORE_START, BEHIND, COMPARE_RECORDS_HELD, UNCHECKED, WAITING_WEIGHTS, WINDOW_CLOSED,
};
pub use node::{
    eth_proofs_of, eth_reading_of, local_level, AfterCompute, ChainAlerts, ChainResume, ChainStopped, ChainTdh,
    ChainUnplanned, CrashHook, LocalProblems, Node, NodeParams, Ports, PowerSource, ReleaseTooOld, Tick, LOCAL_CODES,
};
pub use signer::KeystoreSigner;
pub use store::FileStore;
