//! Execution of the 6529 chain's transactions (CHAIN-SPEC section 5): the
//! parts whose rules are settled, as pure functions over chain-state's
//! `StateView`, so the same code runs on full state and on a witness of
//! the records a block touches.
//!
//! - `tx`: one transaction from the end of admission on: step 9 in 5.7's
//!   one order (the identity checks, the signers, the tip, the nonce, a
//!   claim's items, the fee allowance), the envelope's writes, the handler
//!   in its own overlay, and its work;
//! - `signer`: step 9's signer resolution for a wallet, a shared
//!   account's members and a session key, and the session key step 8
//!   verifies against;
//! - `policy`: an account's policy (1.9), the policy in force, and step
//!   9's check of the signers of an operation it governs;
//! - `nonce`: namespaces, the next nonce and the principal's floor,
//!   NONCE_SKIP's range, and the mempool's window (§1.7);
//! - `handlers`: every operation of rule version 1: IDENTITY_CREATE,
//!   PROFILE_REPLACE, HANDLE_CLAIM, NONCE_SKIP, CAPABILITY_GRANT,
//!   CAPABILITY_REVOKE, RATING_SET, BALANCE_TRANSFER, PAYOUT_SET,
//!   PENDING_CLAIM, SHARED_CREATE, POLICY_SET, RECOVERY_START,
//!   POLICY_CANCEL, the three PROPOSAL_ operations, IDENTITY_KEEP and
//!   IDENTITY_LEAVE (P40 and 1.9-1.12, with §5.5's and §5.7's changes);
//! - `money`: balances, a credit to an address (at once, or pending until
//!   the address claims it), and the pending credits' claim and expiry
//!   (1.10);
//! - `held_money`: holder kind 5, money held at an object's id (an
//!   escrow's, a fee allowance's or a merge's reserve): held from an
//!   address, paid out to an address at once or into the fee pool;
//! - `heirs`: the heir rule (rule version 14): a merged identity's heir
//!   acts for it, and an address bound to the heir counts for it;
//! - `items`: the expiry queue's GRANT_END, HANDLE_COOLDOWN_END,
//!   NAMESPACE_CLEANUP, PENDING_EXPIRE, PROPOSAL_END, PROPOSAL_PURGE and
//!   KEEP_DUE (§5.8), and a block's run of the queue;
//! - `tdh`: the committed TDH day lists execution reads (§5.2), behind
//!   `TdhInputs`;
//! - `daily`: TDH_DAILY_APPLY, the block item that applies a day (§5.3);
//! - `ratings`: a rating's records and index lists, a rater's cap, and the
//!   daily scan that shrinks ratings (§5.5, §5.6);
//! - `bindings`: bindings follow the TDH day (§5.7): a principal's bound
//!   wallets, the split rule, the binding step and its marks, HELD with
//!   IDENTITY_KEEP, IDENTITY_LEAVE and KEEP_DUE, and merges with
//!   MERGE_WORK;
//! - `delivery`: 1.13's award delivery, an account's AwardDelivery mode
//!   and its claimable, `Balance[CLAIMABLE, account, currency]`;
//! - `delegations`: rule version 6's NFTDelegation records (P61 1.14),
//!   their two indexes, the import's writes, and the node's reads by
//!   holder, delegate, collection and use case;
//!   DELEGATION_SET and DELEGATION_REVOKE are in `handlers`;
//! - `decisions`: rule version 7's entries and votes (P61 1.16): an
//!   entry's change and its history, an entry leaving ACTIVE, a voter's
//!   votes and their release walk, SUBMISSION_CREATE, SUBMISSION_WITHDRAW,
//!   VOTE_SET, VOTE_RELEASE, a voter's credit and the daily vote scan;
//! - `levels`: an identity's level as 6529.io computes it (P61 1.14),
//!   which the node serves and no rule of rule version 6 reads;
//! - `awards`: section 7's records at a block's slots and end (7.2, 7.3):
//!   slot weights, the fee shares' credits, the keys' earnings and
//!   enrollment in the settle's list, and section 8's incidents as given;
//! - `settle`: 7.4 and 7.5 over state: a day's settle, its start, its walk
//!   in chunks of system work, vesting, folds and payouts by route;
//! - `system`: a block's system work in §5.1's order, within its budget:
//!   the switch's deletion first while it runs (3.6), else the settle's
//!   chunks first;
//! - `switch`: 3.6's switch to $6529 over state: the switch step at the
//!   activation slot of the entry that changes `currencyAsset`, its
//!   deletion of every $fake6529 record as system work, and the retired
//!   balance a rule's delete takes with it;
//! - `work`: opWork, admission opWork, sigWork and newStateBytes (§5.4);
//! - `meter`: 5.4's meter, which a handler adds its work to as it goes,
//!   its writes' bytes included, and which stops it at `maxWork`;
//! - `fees`: section 6 in execution: step 9's fee coverage and block
//!   budget, the reservation, the charge from the outcome and where it
//!   goes (FEE_POOL, the proposer key's bucket, the refund), 1.9's daily
//!   fee allowance (FeeSpend), the end of a block (FeeMarket, header field
//!   13) and the fee recipients' FeeShares; chain-econ holds the prices
//!   and the arithmetic;
//! - `private_groups`: private groups' key-epoch envelope, a group's
//!   epoch key's KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL: step 8's key,
//!   step 9 in its order, the payer's charge; the wallet operations are in
//!   `handlers`;
//! - `numbers`: the append-only numbers (§1.6);
//! - `eth`: rule version 13's Ethereum input and reading by proof: the
//!   handlers of 0x0D01 and 0x0D02, ETH_PROOF_END, and the reads of what is
//!   proven (`eth::facts`) other operations make;
//! - `consensus`: section 8: the block's consensus context, committees,
//!   slot weights and the proposer, VOTES and a committee's piece, FFG in
//!   state, slot processing's section 8 part, and RANDAO;
//! - `end`: the end of a block in 2.8's order (7.3, 6.2, 4.5, 2.6);
//! - `archive`: the node's awards archive, no rule of the chain: the
//!   records a kept block gives it, their bytes and the logs' frame;
//! - `approvals`: rule version 18's contract wallets' approvals (proposed):
//!   step 8's second pass, step 9's principal rule, the records a
//!   transaction uses, APPROVAL_PROVE and APPROVAL_PROVEN_END;
//! - `wallet_delegates`: rule version 19's contract wallets' delegates
//!   (proposed): the WalletDelegate record, who signs for a wallet, and
//!   the record's one writer;
//! - `typed`: the records execution reads and writes, as structs;
//! - `params`: the rule values execution reads, and `Env`, what a block
//!   gives execution besides state;
//! - `error`: a transaction's verdict apart from an error that stops the
//!   block.
//!
//! Not here yet: PAYOUT_SET's key routes, which wait for the frame's
//! naming (`consensus::naming`); a `TdhInputs` over leaves with LT proofs for a
//! witness; and the block frame, which decodes the block, runs the copy
//! check, then slot processing (`consensus::slot::run`), the header's
//! proposer and reveal (`consensus::randao::check_header`), `system::run`,
//! the sections, and `end::end_of_block`, and computes the roots and the
//! StateCommitment. An address account's Receivable from its
//! authorization is section 8's: until then the settle refuses a
//! validator's address credit that would pend (`settle::pay_out`).
//! `tx::execute_with` is the seam where tests put a stand-in handler, and
//! `tx::execute_charged` the fee step's.
//!
//! The specification is the network's CHAIN-SPEC (P61), the
//! vectors' pin (section 8's move 3: the fix by entries, its hooks and
//! invariant with Placed, the lapse sweep, the price table by rule set),
//! with P40 for the operations and P31 for the records.
//! Execution reads nothing from outside the chain: every input is state,
//! the block, or a list state commits by its root. `tests/` holds:
//! - the spec's vectors of sections 1, 5, 6 and 7 (handlers and their
//!   codes, policies, proposals, pending credits, payout routes, the split
//!   rule, adoption, step 9's one order, the fee log, the end of a block,
//!   and section 7's logs and its credit drain, `spec_awards`), of sections
//!   2 and 4's RANDAO and history (`spec_end`) and of section 8
//!   (`spec_consensus`);
//! - replays of the Lean models' vectors: nonce and handle (`lean_ledger`),
//!   rating and the rating scan (`lean_rating`), multisig
//!   (`lean_multisig`), payout (`lean_payout`), conservation without
//!   section 7 (`lean_conservation`), and FFG in state with the roster's
//!   totals (`lean_finality`);
//! - runs on a witness, each read record left out once
//!   (`common::leave_one_out`); random blocks; and the differential
//!   fuzzer's seeds (`vectors/fuzz/seeds.json`).

pub mod approvals;
pub mod archive;
pub mod attest;
pub mod awards;
pub mod bindings;
pub mod bridge;
pub mod champions;
pub mod consensus;
pub mod control;
pub mod cosign;
pub mod daily;
pub mod decisions;
pub mod delegations;
pub mod delivery;
pub mod end;
pub mod error;
pub mod eth;
pub mod fees;
pub mod halt_clock;
pub use handlers::champion_governance::{count_service, voted_funding_quote};
pub mod handlers;
pub mod heirs;
pub mod held_money;
pub mod holds;
pub mod import;
pub mod items;
pub mod jobs;
pub mod levels;
pub mod membership;
pub mod membership_day;
pub mod merges;
pub mod meter;
pub mod money;
pub mod nonce;
pub mod numbers;
pub mod off_roster;
pub mod ordered;
pub mod outbox;
pub mod params;
pub mod policy;
pub mod prices;
pub mod private_groups;
pub mod ptdh;
pub mod ratings;
pub mod settle;
pub mod signer;
pub mod switch;
pub mod system;
pub mod tdh;
pub mod tx;
pub mod typed;
pub mod validator_seat;
pub mod wallet;
pub mod wallet_delegates;
pub mod waves;
pub mod work;

pub use decisions::entry::EntryOrdinal;
pub use error::{ExecError, Fail};
pub use params::{Block, ClockEntry, Env, EpochClock, Params};
pub use signer::Signer;
pub use tx::{execute, execute_with, Executed, TxOutcome};
