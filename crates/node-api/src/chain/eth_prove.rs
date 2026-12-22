//! "Prove this for me": the drafts that put an Ethereum fact on the 6529
//! chain (P61 "Reading Ethereum by proof", rule version 13), made from the
//! node's own Ethereum source. Nothing is signed or kept: the answer is
//! drafts a wallet signs and submits in nonce order.
//!
//! | Route | Body |
//! | --- | --- |
//! | `POST /api/v1/chain/eth/prove` | [`EthProveRequest`] in, [`EthProve`] out, or API mode's refusal shape |
//! | API mode's `POST /v1/eth/prove` | the same request; the same answer in API mode's envelope (`data`), rate-limited per client (429 `rate_limited`) |
//!
//! **Settings** (`[chain.eth_prove]` in config.toml, each absent value its
//! default): `slots_max` ([`ETH_PROVE_SLOTS_MAX`]), `child_steps_max`
//! ([`ETH_PROVE_CHILD_MAX`]), and API mode's requests per client,
//! `api_per_minute` ([`ETH_PROVE_API_PER_MINUTE`]) and `api_per_day`
//! ([`ETH_PROVE_API_PER_DAY`], a UTC day). API mode's client is the
//! address its gateway's proxy adds last to `X-Forwarded-For` on a
//! connection from a loopback or private address, else the connection's.
//!
//! **What it reads.** Only the node's own Ethereum source: its light
//! client's headers and its execution servers (`eth_getProof`,
//! `eth_getCode`, the block's receipts and the headers between a held one
//! and the block). Each piece is checked before anything is drafted: the
//! headers by parent hash to a header the chain holds, the account and
//! slot proofs against the block's state root, the receipts by rebuilding
//! the block's receipts trie to its receiptsRoot, the code against the
//! account's codeHash. The chain checks every step again when it runs.
//!
//! **What it answers.** The steps in the order they must run, each with
//! its body by field name and API mode's `/v1/draft` answer for the signer
//! (its EIP-712 typed data, txId, unsigned bytes and fee figures), on the
//! nonces `nonce`, `nonce + 1`, ...:
//! 1. EXTERNAL_CHECKPOINT_SUBMIT (0x0D01) steps that reach the block's
//!    header from the nearest header the chain holds above it: CHILD down
//!    from it when it is at most [`ETH_PROVE_CHILD_FIRST`] blocks above,
//!    else HISTORY from it as the anchor (within EIP-2935's 8,191 blocks),
//!    the history contract's account and slot at the anchor proven first by
//!    0x0D02 steps unless the chain holds the slot; CHILD (at most 256 by
//!    default) again where the history contract doesn't exist at the
//!    anchor; none for a held block or `"head"`;
//! 2. EXTERNAL_INPUT_SUBMIT (0x0D02) steps: the account's STATE path; each
//!    slot's STORAGE path; or the RECEIPTS walk to the receipt's leaf and
//!    the leaf in FIRST, MIDDLE and LAST parts (at least two), each step at
//!    most `maxEthStepBytes` and 8 nodes (`chain_tx::eth_steps`).
//!
//! A fact the chain already holds with more than an hour left gets no steps:
//! it is listed in `held`. When every asked fact is held there are no
//! steps at all, the reach's included.
//!
//! **Refusals**, API mode's shape `{ "error": { "code", "message" } }`:
//! - 422 `not_admitted`: the rule set at the head doesn't run 0x0D01 and
//!   0x0D02;
//! - 409 `not_reachable`: no held header at or above the block within the
//!   CHILD limit or the HISTORY window; the message names the nearest held
//!   header;
//! - 409 `not_final`: the block is above the source's finalized block;
//! - from API mode, before any server is asked: 409 `not_reachable` for a
//!   block more than 8,191 blocks below the source's finalized block, and
//!   409 `state_not_held` for an account or slots more than
//!   `state_keep_blocks` below it; 429 `rate_limited` past the client's
//!   requests (`api_per_minute`, `api_per_day`, the client a listed
//!   proxy's forwarded address or the connection's own) and 429 `busy`
//!   past the node's reads for others this minute (`api_reads_per_minute`),
//!   each with `Retry-After`;
//! - 409 `state_not_held`: an account or slot request at a block whose
//!   state the source no longer keeps (its servers prune state older than
//!   about `[ethereum] state_keep_blocks`, [`ETH_STATE_KEEP_BLOCKS`] by
//!   default; `block.state_oldest` says where it starts); receipts and logs
//!   are kept at any age;
//! - 422 `bad_request`: a malformed request, more than 16 slots (by
//!   default), or a log the receipt doesn't have;
//! - 422 `code_too_large`: an account's code over 24,576 bytes (EIP-170);
//! - 502 `source_disagrees`: the source's data doesn't check against the
//!   held header or the light client: nothing is drafted;
//! - 503 `source_unavailable`: no reading yet, or the execution servers
//!   didn't answer;
//! - 429 `rate_limited` (API mode): the client's requests this minute or
//!   this day are used up.
//!
//! **Submitting the steps.** The wallet signs the drafts in nonce order and
//! submits each through `chain/id/submit` (API mode's `/v1/submit`): a 503
//! there means nothing was relayed, so the same signed step is sent again;
//! a 504 means the pool may hold it, so `GET .../tx/{txId}` comes first
//! (the submit contract in [`crate::chain`]'s doc). A step past the pool's
//! nonce window waits (0x0381) until the ones before it are in a block.
//!
//! Hex values are `0x` and lowercase, full length. Block numbers, nonces
//! and timestamps are JSON numbers; amounts in $6529 base units and an
//! account's balance in wei are decimal strings.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::Amount;

/// The most storage slots one request proves, by default; a config value.
pub const ETH_PROVE_SLOTS_MAX: usize = 16;

/// The most CHILD steps a request's reach takes, by default; a config value.
pub const ETH_PROVE_CHILD_MAX: u64 = 256;

/// The blocks below the finalized block at which an Ethereum node keeps
/// state by default, counted from the finalized block: reth's full node's
/// least prune distance, 10,064 blocks counted from its head, less about
/// 114 for the finalized block's lag behind the head (normally 64 to 96),
/// so a stock reth full node with `--rpc.eth-proof-window 10064` proves the
/// whole range; about 1.4 days at 12-second blocks. geth's defaults keep
/// about the last 128 blocks' state. `[ethereum] state_keep_blocks`; the
/// servers' own refusals decide (`state_not_held`).
pub const ETH_STATE_KEEP_BLOCKS: u64 = 9_950;

/// The oldest Ethereum block whose state (an account, its slots) the node's
/// source can prove: `finalized` less `state_keep_blocks`, at least 0. The
/// one source of truth for the prove answer's `block.state_oldest` and the
/// local `GET /api/v1/chain/id/eth/held`'s `state_oldest`. Receipts and
/// logs are proved at any age.
pub fn eth_state_oldest(finalized: u64, state_keep_blocks: u64) -> u64 {
    finalized.saturating_sub(state_keep_blocks)
}

/// The words of a 409 `state_not_held`, before the block it names.
pub const ETH_STATE_NOT_HELD_WORDS: &str =
    "The Ethereum source doesn't keep state that old: choose a block from about the last day";

/// The reach takes CHILD steps when the nearest held header is at most this
/// many blocks above the block; HISTORY from it as the anchor otherwise,
/// which takes at least three steps (the history contract's account and
/// slot, then the header) unless the chain holds the slot.
pub const ETH_PROVE_CHILD_FIRST: u64 = 3;

/// A fact the chain holds with more than this left before it expires
/// (ms) is listed in the answer's `held`, not proved again.
pub const ETH_PROVE_HELD_FOR_MS: u64 = 3_600_000;

/// API mode's prove requests per client a minute, by default; a config
/// value.
pub const ETH_PROVE_API_PER_MINUTE: u32 = 10;

/// API mode's prove requests per client a UTC day, by default; a config
/// value.
pub const ETH_PROVE_API_PER_DAY: u32 = 300;

/// The reads of its Ethereum servers a node gives API mode's prove
/// requests a minute, all clients together, by default; a config value
/// (`[chain.eth_prove] api_reads_per_minute`, [`crate::ports::ReadBudget`]).
/// A read is one call, or one batch of up to
/// [`crate::ports::ETH_READ_BATCH`] headers: a request on a running node
/// takes 2 to 8. The node's own reads never take from it.
pub const ETH_PROVE_API_READS_PER_MINUTE: u32 = 300;

/// EIP-2935's window: a held anchor's history contract holds the hashes of
/// the 8,191 blocks below it.
pub const ETH_PROVE_HISTORY_WINDOW: u64 = 8_191;

/// The largest code an account's answer carries (EIP-170's limit).
pub const ETH_PROVE_CODE_MAX: usize = 24_576;

/// `POST /api/v1/chain/eth/prove`'s body (API mode's `POST /v1/eth/prove`
/// takes the same).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveRequest {
    /// The wallet that signs and pays every step: `0x` and 40 hex digits.
    pub signer: String,
    /// The principal, as API mode's `/v1/draft` takes it (`0x` and 64 hex
    /// digits); null for the wallet's own.
    #[serde(default)]
    pub principal: Option<String>,
    /// The first step's nonce; null for the one the chain expects next.
    /// The steps take `nonce`, `nonce + 1`, ... on `nonce_lane`.
    #[serde(default)]
    pub nonce: Option<u64>,
    #[serde(default)]
    pub nonce_lane: u32,
    /// The Ethereum block: a finalized block's number, or `"head"`, the
    /// chain's newest committed Ethereum head (held, so no reach steps).
    pub block: EthBlockRef,
    pub prove: EthProveWhat,
}

/// A request's block: a number, or the chain's newest committed head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EthBlockRef {
    Number(u64),
    Head,
}

impl Serialize for EthBlockRef {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            EthBlockRef::Number(n) => s.serialize_u64(*n),
            EthBlockRef::Head => s.serialize_str("head"),
        }
    }
}

impl<'de> Deserialize<'de> for EthBlockRef {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match serde_json::Value::deserialize(d)? {
            serde_json::Value::Number(n) => {
                n.as_u64().map(EthBlockRef::Number).ok_or_else(|| serde::de::Error::custom("a block number"))
            }
            serde_json::Value::String(s) if s == "head" => Ok(EthBlockRef::Head),
            _ => Err(serde::de::Error::custom("a block number or \"head\"")),
        }
    }
}

/// What to prove.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum EthProveWhat {
    /// A receipt's log: the transaction's hash, and the log's place in its
    /// own receipt, counting from 0 (0x0D02's `logPos`).
    Log { tx: String, log: u16 },
    /// An account (`0x` and 40 hex digits), and with `slots` its storage
    /// slots (each `0x` and 64 hex digits, at most 16 by default).
    Account {
        account: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        slots: Option<Vec<String>>,
    },
}

/// `POST /api/v1/chain/eth/prove`'s answer.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EthProve {
    pub block: EthProveBlock,
    pub reach: EthReach,
    /// The steps in the order they run, each on the next nonce.
    pub steps: Vec<EthProveStep>,
    /// The steps' fees together, at the next slot's base fees.
    pub fee_total: Amount,
    /// The records the chain holds once the steps run, each after the step
    /// that writes it.
    pub records: Vec<EthProveRecord>,
    /// The drafts are valid until this time (Unix ms).
    pub valid_until: u64,
    /// The rule set in force's nonce window: the pool holds at most this
    /// many of a wallet's next nonces, so a plan of N steps lands over at
    /// least ceil(N / nonce_window) blocks, a step past the window waiting
    /// (NONCE_WINDOW, 0x0381) until the ones before it are in a block.
    pub nonce_window: u16,
    /// An account request's account, as the node checked it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<EthProveAccount>,
    /// A slots request's slots, each value read from the proof the node
    /// checked, in the request's order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slots: Option<Vec<EthProveSlot>>,
    /// A log request's log, as read from the receipt the node proved: the
    /// page binds the plan to the transaction it was asked for, and shows
    /// the contract and topics before anything is signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<EthProveEvent>,
    /// The asked facts the chain already holds with more than an hour
    /// ([`ETH_PROVE_HELD_FOR_MS`]) left: no step proves them again. When
    /// every asked fact is held, `steps` is empty, the reach's steps too.
    #[serde(default)]
    pub held: Vec<EthProveHeld>,
}

/// A log request's log. `tx_hash` is bound to `tx_index` by the block's
/// transactions trie (the node's source rebuilds it to the header's
/// transactionsRoot); `address` and `topics` are read from the receipt
/// whose path to the header's receiptsRoot the node checked, the receipt at
/// `tx_index`. The EthLog record's key is (block, `tx_index`,
/// `log_index`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveEvent {
    pub tx_hash: String,
    /// The transaction's place in its block.
    pub tx_index: u16,
    /// The log's place in its own receipt, counting from 0 (`logPos`).
    pub log_index: u16,
    /// The contract that emitted it.
    pub address: String,
    /// Its topics, each `0x` and 64 hex digits, at most four.
    pub topics: Vec<String>,
}

/// A fact the chain already holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveHeld {
    /// `EthAccount`, `EthSlot` or `EthLog`.
    pub family: String,
    /// The record's state key.
    pub key: String,
    /// When the chain deletes it (ETH_PROOF_END), Unix ms.
    pub expires_ms: u64,
}

/// The block the proof is checked against: for `"head"` the chain's newest
/// committed head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveBlock {
    pub number: u64,
    pub hash: String,
    /// The header's own timestamp, Unix seconds: an approval that counts
    /// only after an opt-in compares this with the opt-in's time before
    /// anyone pays for a step.
    pub timestamp: u64,
    /// The chain holds the header already: no reach steps.
    pub held: bool,
    /// The oldest block whose state the node's source can prove now
    /// ([`eth_state_oldest`] of its finalized block): an account or slot
    /// request below it is refused 409 `state_not_held`; a log's is not.
    pub state_oldest: u64,
}

/// How the steps reach the block's header: `"held"` (no steps), `"child"`
/// (CHILD down from `from`) or `"history"` (HISTORY from the anchor
/// `from`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthReach {
    pub via: EthReachVia,
    /// The held header the reach starts from (the block itself when held).
    pub from: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EthReachVia {
    Held,
    Child,
    History,
}

/// One step: its operation, a plain sentence, its body as API mode's
/// `/v1/draft` takes it, its fee and the draft itself.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EthProveStep {
    /// 1, 2, ...: the order the steps run in, and their nonces' order.
    pub n: u32,
    /// `EXTERNAL_CHECKPOINT_SUBMIT` or `EXTERNAL_INPUT_SUBMIT`.
    pub op: String,
    /// `0x0d01` or `0x0d02`.
    pub op_type: String,
    pub summary: String,
    pub body: serde_json::Value,
    pub fee: Amount,
    /// API mode's `/v1/draft` answer for the signer: txId, typedData,
    /// unsigned bytes, the signatures it needs and its fee figures.
    pub draft: serde_json::Value,
}

/// A record the steps leave on the chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveRecord {
    /// `EthHeader`, `EthAccount`, `EthSlot` or `EthLog`.
    pub family: String,
    /// The record's state key.
    pub key: String,
    /// The step (`n`) that writes it.
    pub after_step: u32,
}

/// An account as the node checked it at the block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveAccount {
    pub address: String,
    pub exists: bool,
    pub nonce: u64,
    /// In wei, a decimal string.
    pub balance: String,
    pub code_hash: String,
    /// The account's code (`eth_getCode` at the block, checked against
    /// `code_hash`); null for an account with no code.
    pub code: Option<String>,
}

/// A slot and its value at the block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EthProveSlot {
    pub slot: String,
    /// The 32-byte word, zero for an empty slot.
    pub value: String,
}
