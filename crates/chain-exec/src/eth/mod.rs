//! Rule version 13's Ethereum sections in execution (P61 "Ethereum input:
//! rule version 13" and "Reading Ethereum by proof: rule version 13",
//! the reference).
//!
//! - `head`: SystemItem 0x0004 ETH_HEAD_ATTEST: its checks, the tallies
//!   and the bar, committing a head, the clean-up, the opening step and
//!   `ethInputRoot`.
//! - `proof`: 0x0D02 EXTERNAL_INPUT_SUBMIT's and 0x0D01
//!   EXTERNAL_CHECKPOINT_SUBMIT's handlers, over chain-tx's pure verifier
//!   and leaf parser (`chain_tx::eth_proof`): the checks in order, the
//!   replacement rule, and one ETH_PROOF_END for each new record.
//! - `proof_end`: the queue item ETH_PROOF_END (0x0F80), its five cases.
//! - `facts`: the reads an operation of a later rule version makes of what
//!   is proven: the committed head, a held header, an account, a storage
//!   word, a log. Each is one record, at 3,700 RU present (2,400 absent),
//!   which the caller adds to its own opWork; no operation carries a proof.
//!
//! **The switch.** Everything here runs only under a rule set with the
//! Ethereum input (`Rules::eth_input`, "runs EXTERNAL_CHECKPOINT_SUBMIT",
//! which `chain_tx::eth_input::open` adds): the handlers are reached only
//! by the two operations, which step 1 refuses elsewhere, and an
//! ETH_PROOF_END item is queued only by them.
//!
//! **Rule version 18** (P61 "Listed contracts on the Ethereum input"):
//! `lines`, a listed contract's line, its life and the reads other parts
//! use; `events`, SystemItem 0x0005 ETH_EVENTS, its checks, its handlers'
//! dispatch and a head's completion. Under `Rules::eth_lines` a committed
//! head's leaf waits for its events' delivery (`head::commit`).

pub mod events;
pub mod facts;
pub mod head;
pub mod lines;
pub mod proof;
pub mod proof_end;
