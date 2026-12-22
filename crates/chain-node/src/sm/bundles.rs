//! The node's side of CHAIN-SPEC 6.5's evidence bundles: what it checks,
//! when, at what cost, and what it keeps.
//!
//! - `queue`: the node rule for checks, two queues each with its own CPU
//!   window, one check at a time, duties first;
//! - `verdict`: the two kinds of failure and the 24-hour bar on a bundle's
//!   senders;
//! - `hold`: the marks, records and bundles a node keeps, and when it lets
//!   them go;
//! - `store`: held evidence on disk, and its restore before fork choice;
//! - `core`: stand-ins for the bundle id and chunks that chain-tx gets with
//!   the bundle codec.
pub mod core;
pub mod hold;
pub mod queue;
pub mod store;
pub mod verdict;
