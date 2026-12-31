//! The 6529 chain's signed transaction envelope.
//!
//! A wallet or session key signs one 32-byte transaction ID, the EIP-712
//! digest of the header and the operation's body under the "6529 Network"
//! domain. This crate turns wire bytes into a checked transaction and back:
//!
//! - `schema`: the operation schemas as data, with canonical encoding (CE)
//!   and EIP-712 hashing driven by the same table;
//! - `header` and `envelope`: SignedTx v1, its txId, and the admission
//!   checks, in CHAIN-SPEC §1.5's order (P61) with P40's result codes;
//! - `ops`: typed bodies of the operations the chain runs and their schema
//!   rules;
//! - `shared`: account policies, a shared account's or an identity's, their
//!   limits, the minimal-set rule and proposal weights (CHAIN-SPEC 1.9,
//!   1.12);
//! - `mempool`: the version rule for one nonce (CHAIN-SPEC 6.5);
//! - `sig`: secp256k1 recovery (wallets, keyType-1 session keys,
//!   co-signers and proposal approvals) and Ed25519 under ZIP-215
//!   (keyType-2 session keys), single and batch, and P-256 for wallets
//!   of keyType 5 (raw) and 6 (passkeys, a WebAuthn assertion the chain
//!   rebuilds), behind a `Verifier` trait;
//! - `ids`, `numbers`, `text`, `codes`: identifiers, account and key
//!   numbers, the closed alphabets and result codes;
//! - `rules` and `params`: every value of the rule set in force (CHAIN-SPEC
//!   3.2), its RuleParams form and 3.2's rules on the values;
//! - `schedule`: the rule schedule's entries, files, root and slot clock,
//!   the schedule's rules and the release list's value entries (3.3, 3.4);
//! - `work`: 5.4's prices and the stateless part of step 9's work bound;
//! - `consensus`: section 8's pure parts: 3.2's bounds on its values, the
//!   possession-proof digest of the one authorization, the Participation
//!   bits and the `authVersion` rule; the block items' CE codecs (the
//!   vote, a VOTES item and a committee's piece, the AUTH item's
//!   Authorization and its digest, a FAULTS item's evidence, the genesis
//!   RosterFile); and 8.1's and 2.7's predicates, `x_active`,
//!   `lease_ended` and `takes_checkpoint` (8.1 to 8.5, 2.7);
//! - `block`: SignedBlockHeader v1's codec and its roots, headerFieldsHash,
//!   blockRoot and proposalDigest (2.2, 2.3);
//! - `identities`: the Identities v1 file the identity import reads (4.7,
//!   1.14), its CE and its rules;
//! - `waves_file`: the Waves v1 file the waves import reads (4.7, 1.15,
//!   1.16), its CE and its rules;
//! - `ptdh` and `ptdh_ops`: the pTDH row (P65, proxy TDH), its definition
//!   and entry, and its four operations' bodies and step-6 rules;
//! - `eth_input`, `eth_ops`, `eth_proof` and `eth_steps`: rule version 13's
//!   Ethereum input and reading by proof, its open function, keys, entry
//!   and digests, its two operations' bodies and step-6 rules, the trie
//!   verifier, the receipt-leaf parser and keccak-256's running state, and
//!   the planner of the steps that put a fact on the chain;
//! - `eth_lines`, `outbox`, `bridge` and `bridge_ops`: the families that
//!   open at rule version 18 (P61 1.24 to 1.27): the listed contracts on
//!   the Ethereum input, their line roles, events and keys; the outbox's
//!   entries, roots and keys; the bridge's lines, its three operations'
//!   bodies and step-6 rules. Each has the `open` and `entry_params` row
//!   18's define calls;
//! - `decisions_export`, `delivery` and `delivery_ops`: the decision export
//!   and the delivery jobs, which open at rule version 18 too (P61 1.28 and
//!   1.31): DECISION_EXPORT_SET's switch and lookup bound; the four
//!   operations' switch, step 1's deliveryOpen gate, keys and entry, and
//!   their bodies, step-6 rules and ids. Each has its `open` and
//!   `entry_params` too;
//! - `statements`: profile statements (PROFILE_STATEMENT_SET and
//!   PROFILE_STATEMENT_REMOVE, D192), what they add to a definition, their
//!   bodies and their step-6 rules;
//! - `merges`: identity merges (IDENTITY_MERGE and IDENTITY_MERGE_STEP,
//!   P61's rule version 10), what they add to a definition, their bodies,
//!   their signature list's rules and their prices;
//! - `ai` and `ai_ops`: the AI row (P61 1.17), 6529 AI's providers, its
//!   definition, and its two operations' bodies, contact forms and step-6
//!   rules;
//! - `assets` and `asset_ops`: created assets (rule version 12), their open
//!   function and key, and their three operations' bodies and step-6 rules;
//! - `pools` and `pool_ops`: pools (rule version 19), their open function
//!   and keys, and their four operations' bodies and step-6 rules;
//! - `nft` and `nft_ops`: the 6529 NFT's basic types (rule version 12),
//!   their open function and keys, and their seven operations' bodies, the
//!   values a rule set opens, and their step-6 rules;
//! - `market` and `market_ops`: the 6529 NFT market (rule version 14),
//!   its open function and keys, and its three operations' bodies, the
//!   values a rule set opens, and their step-6 rules;
//! - `content` and `content_ops`: the 6529 NFT's content changes (rule
//!   version 18), their open function and bounds, and their four
//!   operations' bodies, the values a rule set opens, and their step-6
//!   rules;
//! - `ai_models`: 6529 AI's model list (its part A), its definition, key
//!   and entry, the license table, and its two operations' bodies and
//!   step-6 rules.
//! - `ai_channels`: 6529 AI's paid channels (rule version 15), what they
//!   add to a definition, their keys and entry, their three operations'
//!   bodies and step-6 rules, and the AiVoucher and AiChannelClose digests.
//! - `champions`: founder-run champions (rule version 17), what
//!   they add to a definition, their three operations' bodies and step-6
//!   rules, the consent's digest, and the freeze and the daily cap.
//! - `champion_keys`: champion key creation on the chain (rule version 18,
//!   proposed), what it adds to a definition, its gate, its two
//!   operations' bodies and step-6 rules, and a list's digest.
//! - `mls_devices`: messaging devices (rule version 18, proposed), what
//!   they add to a definition, their gate, and their two operations'
//!   bodies and step-6 rules.
//! - `multisig`: shared accounts and identity policies under native
//!   membership (P61 1.9), the row's definition and entry.
//! - `proposals`: proposal mode (P61 1.12) on the first chain, the row's
//!   definition and entry.
//! - `proposal_actions`: shared account rule changes by proposal and member
//!   approvals (rule version 15, proposed), the row's definition, key and
//!   entry, its forms' bodies and step-6 rules.
//! - `passkeys`: key types 5 and 6 as wallet signers (rule version 9,
//!   proposed), the row's definition and its result codes.
//! - `identity_extras`: rule version 10's five identity operations, their
//!   definition, bodies and step-6 rules.
//! - `wallet_record`: a wallet's own rules record that can't be read
//!   refuses the wallet's transaction instead of stopping the block
//!   (proposed), its definition flag and its two refusals.
//! - `private_groups`: P61's "Private groups", what they put
//!   in a definition, their bodies and step-6 rules, key type 4's step 5
//!   (the key-epoch envelope), the section's constants and prices.
//! - `escrow_record`: an Escrow that step 9 reads for a wallet's class and
//!   can't read refuses the transaction instead of stopping the block
//!   (rule version 18, proposed), its definition flag.
//! - `approvals`: contract wallets' approvals read from Ethereum (rule
//!   version 18, proposed): the approvals contract's identifiers, its
//!   stored word and code facts, APPROVAL_PROVE's body and step-6 rules,
//!   and keyType 3's step-5 rules and gate.
//! - `wallet_delegates`: a contract wallet's delegate (rule version 19,
//!   proposed): keyType 24's gate, the definition's flag and the record's
//!   size.
//!
//! Everything is deterministic: no I/O, clock, threads or floating point,
//! and no dependency on the validator's node crates, so the same code can
//! run inside a zkVM. The specification is the network's CHAIN-SPEC (P61)
//! §1, over P28 §7 and P40 §2-§5; the vectors in `vectors/spec` are
//! CHAIN-SPEC's, and those in `vectors/p40` P40's and P28's own scripts and
//! output.

pub mod actions;
pub mod ai;
pub mod ai_audit;
pub mod ai_channels;
pub mod ai_models;
pub mod ai_ops;
pub mod ai_payments;
pub mod approvals;
pub mod asset_ops;
pub mod assets;
pub mod batch;
pub mod beyond;
pub mod binding_release;
pub mod block;
pub mod bridge;
pub mod bridge_ops;
pub mod champion_anchor;
pub mod champion_governance;
pub mod champion_keys;
pub mod champion_lifecycle;
pub mod champions;
pub mod codes;
pub mod commit_joint;
pub mod consensus;
pub mod content;
pub mod content_ops;
pub mod control;
pub mod cosign;
pub mod curation;
pub mod decision_ops;
pub mod decisions_export;
pub mod delay_cap;
pub mod delegations;
pub mod delivery;
pub mod delivery_ops;
pub mod devnet;
pub mod envelope;
pub mod escrow;
pub mod escrow_record;
pub mod eth_input;
pub mod eth_lines;
pub mod eth_ops;
pub mod eth_proof;
pub mod eth_steps;
pub mod fail_closed;
pub mod glamsterdam;
pub mod handle_fix;
pub mod handles;
pub mod hash;
pub mod header;
pub mod held_money;
pub mod held_transfers;
pub mod holds;
pub mod identities;
pub mod identity_extras;
pub mod ids;
pub mod market;
pub mod market_ext;
pub mod market_ops;
pub mod market_orders;
pub mod member_groups;
pub mod member_helpers;
pub mod membership;
pub mod mempool;
pub mod merge_key_once;
pub mod merges;
pub mod mixed;
pub mod mls_devices;
pub mod multisig;
pub mod network;
pub mod nft;
pub mod nft_held;
pub mod nft_ops;
pub mod nft_rights;
pub mod nft_works;
pub mod numbers;
pub mod ops;
pub mod outbox;
pub mod params;
pub mod passkeys;
pub mod pool_ops;
pub mod pools;
pub mod private_groups;
pub mod proposal_actions;
pub mod proposals;
pub mod proposed;
pub mod ptdh;
pub mod ptdh_classes;
pub mod ptdh_ops;
pub mod r19_assets;
pub mod r19_bridge;
pub mod rules;
pub mod schedule;
pub mod schema;
pub mod seat_admission;
pub mod settle_start;
pub mod shared;
pub mod shared_cancels;
pub mod sig;
pub mod sponsor;
pub mod standing;
pub mod statements;
pub mod submission_edit;
pub mod text;
pub mod validator_seat;
pub mod versions;
pub mod vote_take_back;
pub mod wallet_delegates;
pub mod wallet_record;
pub mod wallet_rules;
pub mod wave_ops;
pub mod waves;
pub mod waves_file;
pub mod work;

#[cfg(feature = "test-utils")]
pub mod testing;

pub use codes::Reject;
pub use envelope::{admit, Account, Admitted, Recovered, SignedTx, Signers};
pub use hash::B32;
pub use header::{SigEntry, TxHeader};
pub use ops::Op;
pub use rules::Rules;
