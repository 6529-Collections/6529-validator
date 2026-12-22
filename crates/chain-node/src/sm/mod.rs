//! The chain engine's state machines: each a pure `step` over a typed
//! state, with its shell in the engine.
//!
//! - `bundles`: the evidence bundles a node checks and holds (CHAIN-SPEC
//!   6.5, 8.8);
//! - `follow`: whether the node follows the chain, and so whether its
//!   duties sign (CHAIN-SPEC 3.3, 8.7);
//! - `forkchoice`: the head, from the justified checkpoint by each key's
//!   latest vote (CHAIN-SPEC section 8, fork choice);
//! - `lists`: an old TDH day's lists, fetched chunk by chunk (CHAIN-SPEC
//!   3.5's chain-tdh-lists);
//! - `mempool`: the transactions a node holds and proposes (CHAIN-SPEC
//!   6.5);
//! - `sync`: the blocks a node asks its peers for: the release chain,
//!   missing parents and catch-up by range (CHAIN-SPEC 2.7, 2.8, 3.5);
//! - `txstatus`: where a sent transaction stands before a block holds it.
pub mod bundles;
pub mod follow;
pub mod forkchoice;
pub mod lists;
pub mod mempool;
pub mod sync;
pub mod txstatus;
