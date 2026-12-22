//! What every state machine's shell shares: the report of a move a
//! machine's table has no row for, and the transition log.
//!
//! A machine is pure: `step(cfg, state, event, now) -> (state, effects)`.
//! When its table has no row for the pair, it leaves the state as it was and
//! returns an `Illegal` effect. The shell that performs the effects calls
//! [`illegal`] with it, wherever the machine runs (the node, node-net,
//! node-compute, node-api, the CLI). [`illegal`] writes one WARN line on the
//! tracing target [`TARGET`] and keeps a record in a small queue of this
//! process; the node's driver takes the records with [`take_illegal`] at each
//! pass and raises the [`ILLEGAL_TRANSITION`] alert. Nothing is dropped
//! silently: when the queue is full, it counts what it did not keep.
//!
//! [`transition`] writes one line of the transition log at DEBUG on the same
//! target (the format of `vectors/sm`), and [`config_line`] the line for a
//! machine's configuration at each process start. The log layer that writes
//! `logs/transitions.jsonl` takes target `sm` at DEBUG; `validator.log`
//! keeps its own level, so only the WARN lines reach it.
//!
//! Each machine's module is added in the block at the end of this file, one
//! `pub mod` line each.

mod report;

pub use report::{
    config_line, illegal, json, take_illegal, transition, transition_line, Illegal, Taken, ILLEGAL_TRANSITION,
    QUEUE_LIMIT, TARGET,
};

// The machines, one `pub mod` line each, below.
pub mod alerts;
pub mod clock;
pub mod clock_trust;
pub mod cycle;
// service lane: the holder's Stop and the update (crates/service-sm).
pub use service_sm::{auto, intent, update};
