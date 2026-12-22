//! The engine's driver (ENGINE.md 1 and 2): the thread named `chain` that
//! owns every piece of chain state, its bounded inboxes, one pass at least
//! every 100 ms in a fixed order, and the snapshot the API reads.
//!
//! - `clock`: the time the driver reads ([`Time`]), which the node crate
//!   implements over node-api's `Clock`, and the slot clock over chain-tx's
//!   schedule that fork choice reads ([`ScheduleClock`]);
//! - `inbox`: the bounded inboxes, each dropping the newest item when full
//!   and counting the drops;
//! - `chain`: the calls the driver makes into the engine's tree and import
//!   ([`Chain`]), and `join`, those calls on `engine::Engine`;
//! - `choice`: fork choice and the bundles' holding, with the writes they
//!   own: fork choice's `Saved`, the holding's file, the bundles' bytes;
//! - `ports`: the extension points for duties, sync, the network and the
//!   mempool, and `duties`, the proposer and the voter behind the one
//!   duties port, sharing the signers and each epoch's plan; `proposer`,
//!   the proposer duty on the engine itself; `joiner`, this node's own
//!   joins and rejoins under rule version 2; `vote_shell`, the check of a
//!   vote piece from the network and the running sums the node forwards
//!   and merges; `stop`, 8.7's count of the votes for a target this node
//!   doesn't hold as valid, which stops it following;
//! - `attest`: TDH attestations under rule version 5, the messages on
//!   `chain-tdh-attest`, their pool and the duty that signs this node's
//!   own;
//! - `core`: one pass, in ENGINE.md's order, and `arrival_log`, what
//!   became of each block that reached the node, one line a block;
//! - `run`: the thread, its panic isolation and the snapshot's publishing;
//! - `snapshot`: what the API reads.
//!
//! **The order of writes.** Fork choice's `Saved` for a block's event is
//! durable before the block: the engine checks a block and writes nothing
//! durable, fork choice adds it and its write is made, then the engine
//! keeps it (8.8; `choice`'s module doc).

pub mod arrival_log;
pub mod attest;
pub mod chain;
pub mod choice;
pub mod clock;
pub mod core;
pub mod draw;
pub mod duties;
pub mod eth_attest;
pub mod inbox;
pub mod join;
pub mod joiner;
pub mod planner;
pub mod ports;
pub mod proposer;
pub mod run;
pub mod snapshot;
pub mod start_floor;
pub mod stop;
pub mod vote_port;
pub mod vote_shell;
pub mod voter;

use std::sync::Arc;

pub use self::chain::{Chain, Open};
pub use self::choice::{Choice, Opened};
pub use self::clock::{ScheduleClock, Time};
pub use self::core::Core;
pub use self::inbox::{Caps, Inboxes, Peer, Pushed};
pub use self::ports::Ports;
pub use self::snapshot::{Run, Snapshot};

/// The running engine, as the node holds it: the inboxes to push to and
/// the snapshot to read. Dropping it stops the engine after its pass.
pub struct Driver<C: Chain + 'static> {
    inboxes: Arc<Inboxes<C>>,
    thread: run::Thread,
}

impl<C: Chain + 'static> Driver<C> {
    /// Starts `core` on its thread.
    pub fn spawn(core: Core<C>) -> std::io::Result<Driver<C>> {
        Driver::spawn_with(core, None)
    }

    /// Starts `core` on its thread, which runs `on_start` first: the node
    /// lowers the thread's priority with it.
    pub fn spawn_with(core: Core<C>, on_start: Option<run::OnStart>) -> std::io::Result<Driver<C>> {
        let inboxes = core.inboxes().clone();
        let thread = run::Thread::spawn(core, inboxes.wake().clone(), on_start)?;
        Ok(Driver { inboxes, thread })
    }

    pub fn inboxes(&self) -> &Inboxes<C> {
        &self.inboxes
    }

    /// The snapshot after the last pass.
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.thread.snapshot()
    }

    /// A reader of the snapshot that doesn't own the engine's thread, for
    /// status: holding it never keeps the engine running.
    pub fn snapshots(&self) -> run::Snapshots {
        self.thread.snapshots()
    }

    /// Whether the thread has ended: the engine is off, too old or stopped.
    pub fn is_finished(&self) -> bool {
        self.thread.is_finished()
    }

    /// Stops the engine after its current pass and waits for it.
    pub fn stop(self) {
        self.thread.stop();
    }
}
