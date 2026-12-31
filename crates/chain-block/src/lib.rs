//! The 6529 chain's blocks (CHAIN-SPEC sections 2 and 5.1).
//!
//! - `codec`: Block v1, SignedBlockHeader v1, BlockBody v1 with its
//!   sections and length-prefixed items, and BlockContext (2.2, 2.4, 2.5);
//! - `roots`: headerFieldsHash, the block root, `proposalDigest`,
//!   `randaoDigest`, the RANDAO mix step, and the body and results roots
//!   (2.3, 2.4);
//! - `copy`: the copy check, which matches a copy's bytes to its root
//!   before anything is executed (2.8, first stage);
//! - `finalized`: the header and state fields of a local replay's
//!   finalized checkpoint;
//! - `validity`: the container rules and the header rules (2.4; 2.8
//!   steps 2, 3 and 6);
//! - `frame`: `apply_block`, a block's slot processing, its sections in
//!   order and its end, every state change through chain-exec (5.1; 2.8
//!   second stage);
//! - `anchor`: the anchor block and state from the genesis files (2.7,
//!   4.7);
//! - `genesis`: the release tooling's writers of those files, entry 0's
//!   schedule file and the first roster from signed authorizations and a
//!   TDH day's wallet list, each checked through the anchor (3.5, 4.7,
//!   8.1);
//! - `bls`: the BLS checks a block needs, behind a trait the node
//!   implements with the keys crate;
//! - `tdh_chunks`: the chunk sizes of `chain-tdh-lists`, shared by the
//!   node's server and its store (3.5);
//! - `votes`: the proposer's VOTES items, merged from the vote pieces it
//!   holds (8.3, 2.4);
//! - `propose`: the block its proposer builds on the slot step it computed
//!   ahead, run and ready for its signature (2.2 to 2.5, 2.8);
//! - `warm`: the roster fix's candidates kept warm in memory, a copy that
//!   follows a state, which the frame can read a parent through.
//!
//! Everything is deterministic: no I/O, clock, threads or floating point,
//! and no dependency on the validator's node crates. The specification is
//! the network's CHAIN-SPEC (P61) at the core crates' pin.

pub mod anchor;
pub mod bls;
pub mod codec;
pub mod copy;
pub mod finalized;
pub mod frame;
pub mod genesis;
pub mod history_proof;
pub mod propose;
pub mod roots;
pub mod store_inclusion;
pub mod store_sidecar;
pub mod tdh_chunks;
pub mod validity;
pub mod votes;
pub mod warm;

/// The test chain, for this crate's tests and the engine's.
#[cfg(any(test, feature = "test-chain"))]
pub mod testing;

#[cfg(test)]
mod spec_vectors;
