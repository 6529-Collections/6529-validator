//! The 6529 chain's state (CHAIN-SPEC section 4).
//!
//! State is two keccak sparse Merkle trees: one over every family outside
//! group 0x0C (appStateRoot), one over group 0x0C (registrationRoot). Both
//! roots go into the 18-word StateCommitment a block header carries.
//!
//! - `tree`: the tree, its hashing and its shape, with structural sharing
//!   so a fork's state costs only its own writes;
//! - `keys` and `records` describe all 85 families in Rule 1, including
//!   `CurrencySwitch` (0x091A), their keys and values and their typed reads and writes.
//! - `proof`: proofs that a key holds a value or is absent, and the
//!   StateProof that binds one to a block root;
//! - `commitment`: the StateCommitment;
//! - `queue`: the bucketed queue that runs expiry work by exact keys;
//! - `randao`: the RANDAO records the chain keeps for 7 days;
//! - `anchor`: the genesis files and the anchor state;
//! - `state`: the view and writer execution uses, overlays that collect a
//!   block's writes as a diff, a block's overlay whose roots come before
//!   it commits, with no copy of the state, witnesses that carry only
//!   what one block touches, so the same execution can run inside a zkVM,
//!   and `State::fork`, a second state for another fork of the chain,
//!   O(1);
//! - `index` (private): the key index, a persistent B+ tree whose nodes
//!   states share, so a fork copies only its root pointer;
//! - `store` (the `fs` feature): state on disk.
//!
//! `tests/spec_section4.rs` passes CHAIN-SPEC's own vectors for section 4.
//! `reference/state_tree.py` is a second implementation of the tree and its
//! proofs in Python; its vectors are in `vectors/`.

pub mod anchor;
pub mod commitment;
mod index;
pub mod keys;
pub mod proof;
pub mod queue;
pub mod randao;
pub mod records;
pub mod state;
#[cfg(feature = "fs")]
pub mod store;
pub mod tree;

pub use commitment::StateCommitment;
pub use proof::{StateProof, TreeProof};
pub use state::{
    BlockOverlay, Diff, Entries, Overlay, Prepared, Recorder, State, StateError, StateScan, StateView, StateWrite,
    FORK_IS_COPY,
};
pub use tree::{RootClass, Tree};
