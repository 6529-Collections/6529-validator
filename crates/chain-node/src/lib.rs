//! The 6529 chain inside the validator: the engine that turns the chain
//! crates' state transition into a running chain.
//!
//! - `bls`: BLS through the workspace's keys crate, as a node gives it to
//!   the anchor, the engine and the vote checks;
//! - `devnet_knobs`: a devnet's knobs for its test harness, files under
//!   the node's data folder, installed only on a devnet;
//! - `driver`: the `chain` thread that runs the engine: its inboxes, its
//!   passes, fork choice and the bundles' holding wired in, and the
//!   snapshot the API reads;
//! - `engine`: the engine's core, the block tree above the finalized
//!   block with the head's state, and a block's way in;
//! - `genesis`: the genesis files a node builds its anchor from, compiled
//!   into a release or, on a devnet, read from disk;
//! - `keyring`: this node's chain keys, as the duties sign with them;
//! - `read`: what the local API's readers see, one snapshot a pass;
//! - `release_schedule`: the rule schedule the release carries (P61 3.3),
//!   its source, the file the build compiles in, and the cut's checks of
//!   them (`schedule-cut`);
//! - `shell`: the mempool's shell, around the mempool machine and the
//!   AUTH and FAULTS pools;
//! - `sm`: the engine's state machines, each a pure `step` over a typed
//!   state, driven by a shell in the engine;
//! - `sync`: sync's shell, the driver's sync port around the sync, lists
//!   and follow machines, over the network's [`sync::SyncNet`];
//! - `store`: the store the engine keeps the chain in, its interface and
//!   the promise each call keeps across a crash, with an in-memory store,
//!   and the API's indexes beside it (`store::index`);
//! - `wire`: the chain-status and chain-blocks bodies, as sync asks and the
//!   node's request bridge serves them.
pub mod bls;
pub mod collected;
pub mod devnet_knobs;
pub mod driver;
pub mod engine;
pub mod genesis;
pub mod grant_roster;
pub mod grant_views;
pub mod keyring;
pub mod membership;
pub mod read;
pub mod release_schedule;
pub mod shell;
// build.rs's check of a release's genesis files, which the tests run too,
// and the imports' file names the start check reads.
#[cfg_attr(not(test), allow(dead_code))]
mod slot_check;
pub mod sm;
pub mod store;
pub mod sync;
pub mod tdh_from;
pub mod wire;
