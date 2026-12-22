//! The node's state machines: each a pure `step` over a typed state, with
//! its shell in the driver (`node_api::sm` has what every shell shares), and
//! the glue that feeds each pure machine its events, writes what its view
//! says into the records, and turns its effects into log lines and alerts.

// join lane
pub mod grant_reask;
pub mod join;
pub mod lease_catchup;
pub mod walk_watch;

// peers lane
pub mod no_peers;

// safety lane
pub(crate) mod elsewhere;
pub(crate) mod evidence;
pub(crate) mod evidence_shell;
#[cfg(test)]
mod lean_vectors;
pub(crate) mod shell;
pub(crate) mod timeline;
pub(crate) mod timeline_shell;

// Grants this node lacks, and the lease's sources.
pub mod grantfetch;
pub mod lease;
