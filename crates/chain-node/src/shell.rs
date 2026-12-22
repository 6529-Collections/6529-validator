//! The mempool's shell: the I/O around [`crate::sm::mempool`] and the AUTH
//! and FAULTS pools (CHAIN-SPEC 6.5). It judges what arrives against the
//! head at the next slot, keeps the holder's own transactions in
//! `mempool/own.log`, runs the hold timers, and hands the proposer its
//! items.
//!
//! This module holds the types the shell's callers build against; the
//! modules below hold the shell:
//! - `run`: what the shell does with a list, a head, a tick, a pick and an
//!   own item;
//! - `port`: the shell on the driver, judging at the engine's head;
//! - `items`: the pool item lists, read and written;
//! - `own_log`: `mempool/own.log`;
//! - `sigs`: AUTH's signature checks' answers, kept while they repeat;
//! - `evidence`: the kind-1 FAULTS item a double vote makes. Its caller is
//!   the bundles' `Effect::Build` (the reference), which the lane
//!   wires to `Shell::add_own_fault` once both are merged.
//!
//! **The holder's own transactions** ([`OwnPool`]). The chain API's submit
//! (the chain-node lane's C2) hands the shell a SignedTx it has built from
//! a draft and the wallet's signature. The shell judges it once, as it
//! judges a copy from the network: admissible but for the nonce at the
//! next slot, after the lower nonces it holds in that namespace, then
//! 6.5's entry window and the version rules. So the caller runs no
//! admission check of its own. A transaction the shell takes is written to
//! own.log before anything goes out, then held and forwarded. A restart
//! sends again every own transaction own.log still shows held.

pub mod evidence;
pub mod items;
pub mod own_log;
pub mod port;
pub mod run;
pub mod sigs;

use chain_tx::codes::Reject;
use chain_tx::hash::B32;

use crate::sm::mempool::{Budget, Dropped};

/// Room in one section of a block: items, and the sum of their lengths,
/// the 4-byte prefixes not counted, as 2.4's `sectionCap` counts them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cap {
    pub items: u32,
    pub bytes: u64,
}

/// What the proposer leaves the pools in a block it builds (2.4's filling:
/// consensus items first, up to the reserve, then transactions). The
/// shell picks within every bound given and within the section caps of
/// the rule set at the block's slot, whichever is smaller.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Room {
    /// AUTH's room, within the reserve the proposer split.
    pub auth: Cap,
    /// FAULTS' room, after the evidence bundles' items the proposer took.
    pub faults: Cap,
    /// The block's bytes left for AUTH and FAULTS items together, each
    /// item with its 4-byte prefix, as `blockMaxBytes` counts them.
    pub consensus_bytes: u64,
    /// TXS's room: items, bytes (prefixes counted) and RU.
    pub txs: Budget,
}

/// The shell's pick for a block, in block order, each item as its section
/// carries it: an AUTH or FAULTS item without its pool wrapper (6.5), a
/// whole SignedTx. Every item was judged at the block's slot after the
/// ones before it, so the sections pass as picked.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Picked {
    pub auth: Vec<Vec<u8>>,
    pub faults: Vec<Vec<u8>>,
    pub txs: Vec<Vec<u8>>,
}

/// An own transaction the shell took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Added {
    pub tx_id: B32,
    /// When it may first be proposed: its send time, plus `holdMs`, plus
    /// its random wait (6.5's hold and wait).
    pub eligible_ms: u64,
}

/// An own transaction the shell refused: P61's code and detail, and the
/// words for the holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused {
    pub reject: Reject,
    pub words: &'static str,
}

/// The holder's words for 0x0382 PENDING_CAP, the refusal when the
/// mempool or a pool is past one of this validator's bounds: the page's
/// own wording, for an authorization and a transfer alike.
pub const FULL_WORDS: &str =
    "This validator's queue for the chain is full. Try again in a few minutes. Nothing was sent.";

/// The holder's words when own.log can't take an own transaction's sent
/// record: it is dropped, and nothing goes out.
pub const UNSAVED_WORDS: &str =
    "This validator couldn't save the transaction to its disk, so nothing was sent. Check the disk has free space, then try again.";

impl Refused {
    /// A refusal with P61's code and detail, and the holder's words for it
    /// where the shell has its own: [`FULL_WORDS`] for 0x0382. Every other
    /// code's words are the API's, from the code.
    pub fn new(reject: Reject) -> Refused {
        let words = if reject.code == chain_tx::codes::PENDING_CAP { FULL_WORDS } else { "" };
        Refused { reject, words }
    }
}

/// Where an own transaction stands, as own.log keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnState {
    /// Held, and sent again after a restart.
    Held,
    /// It left the mempool without a block of the head's chain holding it.
    Dropped { why: Dropped, at_ms: u64 },
    /// A block of the head's chain holds it.
    Included { root: B32, slot: u64 },
}

/// One own transaction: its txId, its SignedTx bytes, when this validator
/// sent it, and where it stands.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnTx {
    pub tx_id: B32,
    pub bytes: Vec<u8>,
    pub sent_ms: u64,
    pub state: OwnState,
}

impl OwnTx {
    /// Its header's nonce; `None` for bytes that don't decode as a
    /// SignedTx, which own.log never holds.
    pub fn nonce(&self) -> Option<u64> {
        chain_tx::envelope::SignedTx::decode(&self.bytes).ok().map(|s| s.header.nonce)
    }

    /// Its header's `expiresAt`, as [`OwnTx::nonce`] reads the nonce.
    pub fn expires_at(&self) -> Option<u64> {
        chain_tx::envelope::SignedTx::decode(&self.bytes).ok().map(|s| s.header.expires_at)
    }
}

/// What became of an own transaction, in the order it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnEvent {
    /// Taken: held and forwarded.
    Held { tx_id: B32, at_ms: u64 },
    /// It left the mempool, and why.
    Dropped { tx_id: B32, why: Dropped, at_ms: u64 },
    /// A block of the head's chain holds it.
    Included { tx_id: B32, root: B32, slot: u64 },
    /// A head move took away the block that held it, and it is held again.
    Back { tx_id: B32, at_ms: u64 },
}

/// The shell as the chain API's submit sees it. `Head` is what the shell
/// judges against: the engine's head, borrowed on the driver's thread,
/// whose type the driver's ports give.
pub trait OwnPool {
    type Head: ?Sized;

    /// Judges `signed_tx` against `head` at `now_ms`; on success writes it
    /// to own.log, durably, then holds and forwards it.
    fn add_own(&mut self, head: &Self::Head, now_ms: u64, signed_tx: Vec<u8>) -> Result<Added, Refused>;

    /// The events of own transactions since the last call, oldest first.
    fn own_events(&mut self) -> Vec<OwnEvent>;

    /// One own transaction, as own.log keeps it.
    fn own(&self, tx_id: &B32) -> Option<OwnTx>;
}
