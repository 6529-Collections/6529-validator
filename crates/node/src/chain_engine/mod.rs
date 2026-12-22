//! The 6529 chain's engine in the validator process: what the node hands
//! it (ENGINE.md 1). The engine writes nothing of the daily path, and the
//! daily path reads nothing of the engine.
//!
//! - `keys`: this computer's keys as the engine's duties sign with them,
//!   each through its own chain signer;
//! - `run`: the chain as the validator runs it: its genesis, its folder,
//!   its store, days and index, the ports it starts with;
//! - `start`: the engine opened on its store and its driver spawned, and
//!   what status and the API say of it;
//! - `devnet_log`: on a devnet, the planner's proposers and each block
//!   kept, logged for the devnet scripts;
//! - `unplanned`: the planner's draws watched, so an epoch without duties
//!   is logged and alerted (CHAIN_UNPLANNED);
//! - `joins`: this computer's own joins and rejoins under rule version 2,
//!   which the chain driver's joiner sends, in the log;
//! - `champion_keys`: on a devnet whose genesis names a committee, the
//!   champion signing service's duty (the champion-keys crate's
//!   prototype), which no chain rule reads;
//! - `champion_lists`: that service's CHAMPION_LIST records, kept on disk
//!   by the index port as the chain finalizes them.
pub mod champion_keys;
pub mod champion_lists;
pub mod committee;
pub mod devnet_log;
pub mod frozen;
pub mod import_log;
pub mod joins;
pub mod keys;
pub mod own;
pub mod refetch;
pub mod run;
pub mod start;
#[cfg(test)]
mod term_replay;
pub mod turns;
pub mod unplanned;
