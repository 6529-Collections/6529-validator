//! The block explorer's JSON: search, a block, a transaction and an
//! account, under `/api/v1/chain/`, each read from this node's store, its
//! index, its day logs and the head's state, never from anywhere else.
//!
//! | Route | Body |
//! | --- | --- |
//! | `GET /api/v1/chain/find?q=TEXT` | [`Find`] (at most 10 matches) |
//! | `GET /api/v1/chain/block/{height}` or `/{root}` | [`ChainBlock`] |
//! | `GET /api/v1/chain/tx/{id}` | [`TxView`] |
//! | `GET /api/v1/chain/account/{account}` | [`ChainAccount`] |
//! | `GET /api/v1/chain/account/{account}/transfers?before=ID&limit=N` | [`TransferList`](super::TransferList), `/transfers`' body from the account's side |
//! | `GET /api/v1/chain/account/{account}/txs?before=ID&limit=N` | [`TxList`]: all its transactions, transfers and the rest |
//!
//! The JSON follows the chain API's rules ([`super`]): amounts in base
//! units as decimal strings, times in Unix ms, days with their `date`, hex
//! full length and lowercase, unknown values `null` and never left out,
//! and `as_of` on each body but the transfers', which is `/transfers'`.
//! An account is its address (`0x` and 40 hex) for an address account,
//! else its 32-byte ID; rule version 1 holds no names, so the chain gives
//! none (a key's `name` is only what this computer calls its own key).
//!
//! **`own`** on a block's proposer, its votes, the slots around it and a
//! key a search finds means this computer's account: "You", as the Chain
//! page's table shows it. On an account's keys it means a key on this
//! computer.
//!
//! **Not exact, and said so.** What the node can't know is a field of its
//! own, never a guess:
//! - a transaction's `result` is null where no execution recorded it (a
//!   block before this node's index began, or a row a rebuild read from the
//!   block's bytes alone);
//! - a block's `votes` and `around` are null before the day logs (rc.18),
//!   and its proposer's account is then the key's account in the head's
//!   state, `recorded` false;
//! - `final_time` is null where the index didn't keep it (a block with no
//!   transaction or award row, or one finalized while catching up);
//! - an account's days before the node's ledger have `awards_recorded`
//!   false, and the days its validator list reaches are the ones the head's
//!   state still keeps (about a week);
//! - balances are the head's: `as_of.final` says whether the head is final.

use serde::{Deserialize, Serialize};

use super::{
    AccountKind, Amount, AsOf, AwardParts, Coverage, Direction, FeePaidBy, Held, HeldReturn, IncidentKind, PaidFor,
    TransferState, Weight,
};

/// `/chain/find`'s most matches.
pub const FIND_MOST: usize = 10;
/// The longest search text the route takes.
pub const FIND_TEXT_MOST: usize = 200;
/// The days an account's page lists: the head's day and the 29 before.
pub const ACCOUNT_DAYS: u32 = 30;

/// `GET /api/v1/chain/find?q=TEXT`: what the text names on this chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Find {
    /// The text as searched, trimmed.
    pub q: String,
    /// At most [`FIND_MOST`], exact matches first, then those whose ID
    /// starts with the text. Empty: nothing on this chain. By its first
    /// digits a search finds the transactions and accounts the node's index
    /// has rows of, and the blocks it holds rows of (those not final yet,
    /// and final ones with a transaction or award row); any block is found
    /// by its full root or its height.
    pub matches: Vec<FindMatch>,
    pub as_of: AsOf,
}

/// One thing a search found.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FindMatch {
    /// A block by its height or its root, on any branch the store holds:
    /// `on_chain` false for one the head's chain doesn't take.
    Block { height: u64, root: String, on_chain: bool, state: BlockState },
    /// A transaction on the chain; one only a block off the chain holds
    /// (`waiting_for_block`, `height` that block's); or one this computer
    /// sent that no block holds yet (`height` null).
    Tx { id: String, height: Option<u64>, state: TransferState },
    /// An account: any address, or an ID the chain or the index knows.
    /// `keys` counts the keys the head's state names for it, null when it
    /// can't be read.
    Account { account: String, own: bool, validator: bool, keys: Option<u32> },
    /// A validator key: by its ID, or by its 8-hex code on the head day's
    /// list. `account` is null when the head's state names none; `own`
    /// when it is this computer's account.
    Key { key_id: String, key_code: String, account: Option<String>, own: bool },
    /// A day of the chain, from a date.
    Day { day: u32, date: String },
    /// A kind a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// Where a block is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockState {
    Final,
    /// On the head's chain at or below the safe block (`ChainView::safe`),
    /// not final yet. A node before rc.26 says `not_final`.
    Safe,
    /// On the head's chain above the safe block.
    NotFinal,
    /// Held by the store on a branch the head's chain doesn't take.
    OffChain,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// A block named by its height and root.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockLink {
    pub height: u64,
    pub root: String,
}

/// `GET /api/v1/chain/block/{height|root}`: one block, from its bytes in
/// the store, its rows in the index and its turn in its day's log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainBlock {
    pub height: u64,
    pub root: String,
    pub slot: u64,
    /// Its slot's start.
    pub time: u64,
    pub day: u32,
    pub date: String,
    /// The symbol of the currency its day's amounts are in: its fees and
    /// base fees.
    pub currency: String,
    pub state: BlockState,
    /// When it became final, by the chain's time; null until then, and
    /// where the node didn't keep it.
    pub final_time: Option<u64>,
    /// Null for the chain's first block, the anchor, and where the store
    /// doesn't hold the parent (a node begun at a checkpoint).
    pub parent: Option<BlockLink>,
    /// The block after it on the head's chain; null at the head, off the
    /// chain, and where the node can't place it.
    pub next: Option<BlockLink>,
    /// Null for the anchor, which no key made.
    pub proposer: Option<BlockMaker>,
    pub roots: HeaderRoots,
    pub rule_version: u32,
    /// The body's length in bytes (header field 11).
    pub body_bytes: u32,
    /// Header field 13: each fee resource the block used, and the base fee
    /// its transactions paid for it.
    pub resources: Vec<ResourceUsed>,
    /// The fees its transactions paid together; null when any result isn't
    /// recorded, and on a block off the chain with transactions.
    pub fees: Option<Amount>,
    /// Its transactions in block order, each as `/chain/tx` gives it. On
    /// a block off the chain, a row's `block` is this block, its `state`
    /// the transaction's on the chain (`waiting_for_block` when the chain
    /// holds it nowhere), and its fee, work, result and final times null.
    /// On a block newer than the node's index, results read as not
    /// recorded until the index has it.
    pub transactions: Vec<ChainTx>,
    /// Its SYSTEM section's items in block order, each as chain-api's
    /// `system_items` reads it from the block's bytes: a TDH day's apply,
    /// a TDH attestation, an Ethereum head attestation. Left out when the
    /// block has none, and from an older node, which doesn't send it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub system: Vec<SystemItemView>,
    /// The votes it first included, by slot, the ones a roster copy placed
    /// first; null when not recorded.
    pub votes: Option<Vec<BlockVote>>,
    /// Of the votes: `all`; `part` when a vote group's roster copy can't
    /// be read, so only the votes placed are listed; `none` with `votes`
    /// null.
    pub votes_recorded: Coverage,
    /// The chain's slots around the block's, 8 each side up to the head's
    /// slot, in order; null when not recorded.
    pub around: Option<Vec<SlotCell>>,
    /// For a block off the chain, the block the chain has at its height;
    /// null otherwise, and when the chain has none there yet.
    pub chain_block: Option<BlockLink>,
    pub as_of: AsOf,
}

/// Who made a block: its key, from the header; the key's account from the
/// node's record of the block when `recorded`, else from the head's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockMaker {
    pub key_id: String,
    /// From the record or the head's state, which agree: a key's ID binds
    /// its public key. Null when neither names the key.
    pub key_code: Option<String>,
    pub account: Option<String>,
    /// This computer's account made it.
    pub own: bool,
    /// The account is the node's record of the block (true), or the key's
    /// in the head's state (false: the block came before the node recorded
    /// proposers, and the key may have moved since).
    pub recorded: bool,
    /// The slot's backup made it, not its proposer (P61 8.2 from rule
    /// version 4), as the node's record of the block says: "made by the
    /// backup". False for a block the node has no record of.
    #[serde(default)]
    pub backup: bool,
}

/// A block header's three roots.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderRoots {
    /// `stateCommitment`: the state after the block.
    pub state: String,
    pub body: String,
    pub results: String,
}

/// One fee resource a block used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceUsed {
    pub resource: u8,
    /// What it meters; null for a resource the block's rules don't name.
    pub kind: Option<super::ResourceKind>,
    pub used: u64,
    /// The base fee a unit its transactions paid.
    pub per_unit: Amount,
}

/// A vote a block first included.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockVote {
    /// The slot voted in.
    pub slot: u64,
    /// The chain's newest block at that slot; null when none is known.
    pub height: Option<u64>,
    pub key_id: String,
    /// Null when no roster copy placed the vote.
    pub key_code: Option<String>,
    pub account: String,
    /// Its weight: 0 when its target was another chain's.
    pub w: Weight,
    /// This computer's account's vote.
    pub own: bool,
}

/// A slot of the chain around a block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotCell {
    pub slot: u64,
    /// The chain's block in the slot; null for a slot with none.
    pub height: Option<u64>,
    pub root: Option<String>,
    #[serde(rename = "final")]
    pub final_: bool,
    /// At or below the safe block, its slot or a final one's included; false
    /// from a node before rc.26.
    #[serde(default)]
    pub safe: bool,
    /// Made by this computer's account.
    pub own: bool,
}

/// A transaction as the explorer shows it: a row of a block, or the body
/// of `/chain/tx` ([`TxView`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainTx {
    /// The txId.
    pub id: String,
    /// `transfer`, or for any other kind its op code, `0x` and 4 hex.
    pub kind: String,
    /// The account that signed it.
    pub from: String,
    /// A transfer's recipient; null for another kind.
    pub to: Option<String>,
    pub amount: Option<Amount>,
    pub asset: Option<TxAsset>,
    /// The fee it paid; null before a block on the chain holds it, and
    /// where its result isn't recorded.
    pub fee: Option<Amount>,
    /// The most it signed to pay.
    pub max_fee: Amount,
    /// The computation it used, in RU; null as `fee`.
    pub computation: Option<u64>,
    pub nonce: u64,
    /// Null where no execution recorded it, and before a block on the chain
    /// holds it.
    pub result: Option<TxResult>,
    pub state: TransferState,
    /// The block on the head's chain that holds it; for a transaction
    /// only a block off the chain holds, that block (`state`
    /// `waiting_for_block`); null for neither.
    pub block: Option<TxBlock>,
    pub final_time: Option<u64>,
    /// When the node expects it final; null once it is, when it can't be,
    /// and once that time has passed with it still not final.
    pub final_eta: Option<u64>,
    /// `out` when this computer's account sent it, `in` when it received
    /// it, null for neither.
    pub own: Option<Direction>,
}

/// `GET /api/v1/chain/tx/{id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxView {
    /// Fee currency in this block, even if the chain has since changed currency.
    /// Absent for older rules and when the selected execution is unavailable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_asset: Option<String>,
    #[serde(flatten)]
    pub tx: ChainTx,
    /// What the transaction does, read from its block's bytes. Null for a
    /// transaction no block on this node holds (one this computer sent
    /// that waits), an operation this release can't read, and when the
    /// block couldn't be read just then; and from an older node, which
    /// doesn't send it.
    #[serde(default)]
    pub op: Option<TxOp>,
    /// Who signed it, as far as its header says: one entry per signature,
    /// in the transaction's order. Null as `op`.
    #[serde(default)]
    pub signers: Option<Vec<TxSigner>>,
    /// A transfer whose credit waits for its recipient: where it is
    /// ([`Held`]). Null for any other transaction, a credit that landed at
    /// once, and where the node didn't record it (`held_unknown`); sent as
    /// null, as `op` and `signers` are. Null for a BATCH_TRANSFER too: each
    /// payment's credit is in `held_outputs`, and on its `/transfers` row.
    #[serde(default)]
    pub held: Option<Held>,
    /// As `Transfer::held_unknown`: the credit could have been held and
    /// the node doesn't know. Left out when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_unknown: bool,
    /// A BATCH_TRANSFER's payments' held credits, in its body's order:
    /// where each waits or went ([`Held`]), null for one that landed at
    /// once. Left out for any other transaction, and where the node didn't
    /// record them (`held_unknown`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub held_outputs: Option<Vec<Option<Held>>>,
    /// Who paid its fee when a sponsor did ([`FeePaidBy`]); null when its
    /// signer's side paid. Left out where the node doesn't know: a
    /// transaction no block on this node's chain holds, a block from a
    /// rebuild whose old extra.log record was lost, a block a release
    /// before the fee sponsors' row kept.
    #[serde(default, deserialize_with = "super::known", skip_serializing_if = "Option::is_none")]
    pub fee_paid_by: Option<Option<FeePaidBy>>,
    pub as_of: AsOf,
}

/// A transaction's operation: `type`, its name in lower case
/// (`handle_claim`, `rating_set`), and its body's fields by plain
/// snake_case names, beside it. Each operation's fields are listed where
/// the node builds them (chain-api's `tx_ops`). The values follow the
/// chain API's rules: IDs, keys and hashes `0x` and hex, an account as
/// everywhere else (`0x` and 40 hex digits for an address, 64 for an
/// identity), amounts and any other number of 64 bits or more but a time
/// as decimal strings, times as Unix ms numbers, and an empty text, CID or
/// absent ID `null`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxOp {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// One SYSTEM item of a block: `kind`, a stable word (`tdh_daily_apply`,
/// `tdh_attestation`, `eth_head_attestation`, or `unknown` for a kind this
/// release can't read), and its fields by plain snake_case names beside
/// it, as chain-api's `system_items` lists them. The values follow the
/// chain API's rules, as a transaction's `op` does: hashes and roots `0x`
/// and hex, numbers of 64 bits or more as decimal strings, a time in
/// another unit than Unix ms named for it (`timestamp_s`), a code as a
/// word, signers as the roster indexes whose bits are set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemItemView {
    pub kind: String,
    #[serde(flatten)]
    pub fields: serde_json::Map<String, serde_json::Value>,
}

/// One signature of a transaction. Only the first, the signer's, has its
/// key named in the header; the others are known by their role alone,
/// since naming their wallets would mean recovering them from the
/// signatures, which this read doesn't do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxSigner {
    pub role: SignerRole,
    /// The key's type: 1 a secp256k1 key (a wallet, or a session key under
    /// a grant), 2 an Ed25519 session key, and from rule version 9 5 a
    /// P-256 key (a recovery code) and 6 a passkey, each a wallet's.
    pub key_type: u8,
    /// The signing key's ID (header field 4); null but on the signer's
    /// entry.
    pub key_id: Option<String>,
    /// The wallet's address, `0x` and 40 hex digits, when a wallet signed:
    /// key type 1, 3 (a contract wallet, P61 rule version 14), 5 or 6 with
    /// no grant.
    pub wallet: Option<String>,
    /// The session key, when one signed: an Ed25519 key's ID, or a
    /// secp256k1 session key's address.
    pub session_key: Option<String>,
    /// The grant a session key signed under (header field 5).
    pub grant: Option<String>,
}

/// What a signature is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignerRole {
    /// The key the header names.
    Signer,
    /// The fee sponsor's.
    Sponsor,
    /// Another member of a shared account.
    Cosigner,
    /// The wallet an `identity_join` adds: the operation's `wallet`.
    Joiner,
    /// A wallet of the identity an `identity_merge` ends (its `from`):
    /// every wallet of it signs (P61, rule version 10).
    MergeSource,
    /// A new member of a wallet's rules proving its key (rule version 9):
    /// on a `policy_set` or `recovery_start`.
    NewSigner,
    /// A role a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// `GET /api/v1/chain/account/{account}/txs?before=ID&limit=N`: every
/// transaction the account sent, signed or received on the chain, newest
/// first, as the explorer shows a transaction. An identity's are those it
/// acted in and the one that created it, a shared account's likewise; a
/// wallet's are those it signed, for itself or for its identity, and the
/// transfers it received. An operation that names an account in its body
/// is in that account's list too: the wallet an `identity_join` adds or an
/// `identity_remove` removes, a sponsor's beneficiaries, an escrow's
/// parties, who an issue or a send of units names, and the identity a
/// rating rates. A rating kept by a release before ratings named their
/// target is in its rater's list alone until the index is rebuilt or
/// filled from the blocks' bytes: `ratings_received_from` says below what
/// height, and `complete` is false on a page that reaches below it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxList {
    /// At most `limit` (1 to 100, 20 by default), after `before` when
    /// given: a transaction's ID, as `/transfers` pages. This computer's
    /// own account lists the transfers it sent that no block holds yet
    /// first.
    pub transactions: Vec<ChainTx>,
    pub more: bool,
    /// Whether the list is whole as far down as the page reaches (its last
    /// row, or the chain's first block on the last page): false while the
    /// node's index counts from a later day or doesn't hold the read's
    /// head yet, and on a page that reaches below `ratings_received_from`.
    /// False from a node before it.
    #[serde(default)]
    pub complete: bool,
    /// The height below which a rating this identity (or shared account)
    /// received may not be listed yet on this node; null when none may be
    /// missing, and always for a wallet's list, as a rating rates an
    /// identity.
    #[serde(default)]
    pub ratings_received_from: Option<u64>,
    /// The held credits the account sent that came back to it unclaimed in
    /// the page's span, newest first: those after the page's oldest row
    /// and before `before`'s (to the account's start on its last page),
    /// so each is on exactly one page. A return at a block's height sorts
    /// above that block's transactions.
    #[serde(default)]
    pub returns: Vec<HeldReturn>,
    pub as_of: AsOf,
}

/// The asset a transfer moved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxAsset {
    pub id: String,
    /// The currency's symbol when it is the chain's currency at the
    /// transaction's slot; for any other asset its own symbol, from its
    /// Asset record at the head (rule version 12); null when the node
    /// couldn't read it.
    pub symbol: Option<String>,
    /// The places its amounts are written with: 18 for the currency, the
    /// asset's own for another; absent as `symbol`, and from an older node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decimals: Option<u8>,
    /// Its Asset record's kind: 1 the currency, 2 an asset an identity
    /// created (a community asset), 3 a bridged asset, 4 a pool's shares;
    /// absent as `decimals`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<u8>,
}

/// A transaction's result, as its block's execution recorded it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxResult {
    pub ok: bool,
    /// P40's code, `0x` and 4 hex digits, A to F in upper case as
    /// `/transfers`' `error.code` writes it; `0x0000` when it went through.
    pub code: String,
    pub detail: u32,
    pub words: String,
}

/// The block that holds a transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TxBlock {
    pub height: u64,
    pub root: String,
    pub time: u64,
    /// Its place among the block's transactions, from 0.
    pub position: u32,
    /// How many transactions the block holds.
    pub of: u32,
    #[serde(rename = "final")]
    pub final_: bool,
    /// At or below the safe block (`ChainView::safe`), true for a final one
    /// too; false off the chain, and from a node before rc.26.
    #[serde(default)]
    pub safe: bool,
}

/// `GET /api/v1/chain/account/{account}`: an account at the head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainAccount {
    pub account: String,
    pub kind: AccountKind,
    /// This computer signs for it.
    pub own: bool,
    /// The symbol of the head's currency, which the amounts are in.
    pub currency: String,
    /// What it can spend (`Balance[ADDRESS]`).
    pub available: Amount,
    /// Its buckets' unvested amounts together.
    pub vesting: Amount,
    /// An identity's money (P61 6.3): its own leftover and each bound
    /// wallet's balance. Null for an address account, and from a node
    /// before rule version 7's balance model.
    #[serde(default)]
    pub holdings: Option<AccountHoldings>,
    /// Null when the head's state holds no validator authorization of it,
    /// and no day it keeps a list for has it.
    pub validator: Option<AccountValidator>,
    /// The keys the head's state names for it, this computer's among them,
    /// in the account's order.
    pub keys: Vec<AccountKey>,
    /// Its last [`ACCOUNT_DAYS`] days, newest first, none before the
    /// chain's first.
    pub days: Vec<AccountDay>,
    pub totals: AccountTotals,
    /// The chain's fault records against its keys or itself, newest first.
    pub faults: Vec<AccountFault>,
    pub as_of: AsOf,
}

/// An identity's money at the head (P61 6.3). From rule version 7 nothing
/// is sent into an identity: its fees come from `identity` while that
/// covers them, else from the signing wallet, or for a session key from
/// the identity's anchor wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountHoldings {
    /// `identity` and every wallet's `amount` together.
    pub total: Amount,
    /// The identity's own balance, `Balance[PRINCIPAL p]`: what is left of
    /// what was sent to it before rule version 7.
    pub identity: Amount,
    /// Its bound wallets in BoundAt order, each with its
    /// `Balance[ADDRESS]`: the order they were bound, which a wallet's
    /// removal reorders.
    pub wallets: Vec<WalletHolding>,
}

/// One bound wallet of an identity and its balance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletHolding {
    /// `0x` and 40 hex digits.
    pub address: String,
    pub amount: Amount,
}

/// An account's part as a validator.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountValidator {
    /// Its authorization names keys.
    pub authorized: bool,
    /// It is on the head day's list of validators.
    pub on_list: bool,
    /// The first day of its current run on the list, from the index's
    /// records of each day's list; null while off, and when the index
    /// doesn't reach back to the run's start.
    pub since_day: Option<u32>,
    pub since_date: Option<String>,
    /// Each day the head's state still keeps a list for (about a week),
    /// oldest first, and whether it was on it.
    pub days: Vec<ListDay>,
}

/// Whether an account was on a day's list of validators.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListDay {
    pub day: u32,
    pub date: String,
    pub on: bool,
}

/// One of an account's keys, at the head.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountKey {
    pub key_id: String,
    /// 8 hex digits; null when the head's state holds no public key of it.
    pub key_code: Option<String>,
    /// Its authorization names it (not dropped).
    pub named: bool,
    /// Its share of the account's weight, 0 to 10,000.
    pub share: u16,
    /// Its weight on the head day's list; 0 when off it.
    pub weight: Weight,
    /// Blocks it made and votes with weight the chain first included, on
    /// the head's day.
    pub blocks: u32,
    pub votes: u32,
    /// A key on this computer.
    pub own: bool,
    /// The name this computer gave it; null for another computer's key and
    /// an own key with no name.
    pub name: Option<String>,
}

/// One day of an account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountDay {
    pub day: u32,
    pub date: String,
    /// The symbol the day's amounts are in.
    pub currency: String,
    /// Final blocks it made, and those above them on the head's chain;
    /// null when the node's index doesn't hold the day whole.
    pub blocks: Option<u32>,
    /// What the settle paid it for the day, its keys and own bucket
    /// together; null when nothing has yet (today, a day not settled, or a
    /// day paid in a later day's lump: `paid_for` there says so).
    pub award: Option<AwardParts>,
    pub released: Option<Amount>,
    pub paid_for: Option<PaidFor>,
    /// Whether the node holds the day's settle rows: false before its
    /// ledger began, when `award` null means "not recorded", not "none".
    pub awards_recorded: bool,
}

/// An account's sums from the node's ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountTotals {
    /// The awards the settle paid it from `from_day` on; for this
    /// computer's account, the Awards page's figure, which counts what it
    /// held when the node's ledger began too.
    pub earned: Amount,
    /// The final blocks it made since `from_day`, with those above them on
    /// the head's chain.
    pub blocks: u64,
    /// The first day the sums cover; null when they cover every day since
    /// the chain's first.
    pub from_day: Option<u32>,
    pub from_date: Option<String>,
}

/// A fault the chain recorded: one of the account's keys signed two
/// votes or two blocks it shouldn't have.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountFault {
    /// The block that carried the evidence.
    pub evidence_height: u64,
    pub day: u32,
    pub date: String,
    pub kind: IncidentKind,
    /// The key's code, 8 hex digits; null when the node recorded no key
    /// for it (a double proposal read from the block's bytes alone), or
    /// the head's state holds no public key of it.
    pub key: Option<String>,
}

/// `/chain/block/{id}`'s block: by height or by root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockId {
    Height(u64),
    /// `0x` and 64 lowercase hex digits.
    Root(String),
}

/// What a search's text can name, read the same way by the node and the
/// fake: each part is checked against the chain by the reader.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FindText {
    /// Digits alone, commas allowed (`58,431`): a block's height.
    pub height: Option<u64>,
    /// A date (`2026-11-14`, `14 Nov`, `14 Nov 2026`, `Nov 14`): its day.
    /// Without a year, the latest such day at or before `today`.
    pub day: Option<u32>,
    /// 64 hex digits, `0x` or not, as `0x` and lowercase: a transaction,
    /// a block's root, an identity account or a key's ID.
    pub id: Option<String>,
    /// 40 hex digits, `0x` or not, as `0x` and lowercase: an address
    /// account.
    pub address: Option<String>,
    /// 8 hex digits without `0x`, lowercase: a key's code.
    pub code: Option<String>,
    /// 4 to 63 hex digits but 40, lowercase, without `0x`: the start of an
    /// ID or an address. Only with `0x` written or a letter `a` to `f` in
    /// it, so a height is never also a prefix.
    pub prefix: Option<String>,
}

impl FindText {
    /// The text `q`, trimmed, on day `today` (the head's).
    pub fn of(q: &str, today: u32) -> FindText {
        let q = q.trim();
        let mut f = FindText::default();
        let digits: String = q.chars().filter(|c| *c != ',').collect();
        if !digits.is_empty() && digits.len() <= 20 && digits.bytes().all(|b| b.is_ascii_digit()) {
            f.height = digits.parse().ok();
        }
        f.day = day_of_text(q, today);
        let (with_0x, hex) = match q.strip_prefix("0x").or_else(|| q.strip_prefix("0X")) {
            Some(h) => (true, h),
            None => (false, q),
        };
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return f;
        }
        let hex = hex.to_ascii_lowercase();
        match hex.len() {
            64 => f.id = Some(format!("0x{hex}")),
            40 => f.address = Some(format!("0x{hex}")),
            _ => {}
        }
        if hex.len() == 8 && !with_0x {
            f.code = Some(hex.clone());
        }
        let letters = hex.bytes().any(|b| b.is_ascii_alphabetic());
        if (4..64).contains(&hex.len()) && hex.len() != 40 && (with_0x || letters) {
            f.prefix = Some(hex);
        }
        f
    }
}

const MONTHS: [&str; 12] = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

/// The day a date names: `2026-11-14`, `14 Nov`, `14 Nov 2026`, `Nov 14`
/// or `Nov 14 2026`, a month by its first three letters or more, in any
/// case. Without a year, the latest such day at or before `today`; `None`
/// for anything else, or a date that doesn't exist.
pub fn day_of_text(s: &str, today: u32) -> Option<u32> {
    let s = s.trim().replace(',', " ");
    if let Some((y, rest)) = s.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        let all = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !(y.len() == 4 && all(y) && all(m) && all(d) && m.len() <= 2 && d.len() <= 2) {
            return None;
        }
        return day_of_ymd(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?);
    }
    let words: Vec<&str> = s.split_whitespace().collect();
    let month = |w: &str| {
        let w = w.to_ascii_lowercase();
        if w.len() < 3 || !w.bytes().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        MONTHS.iter().position(|m| w.starts_with(m))
    };
    let num = |w: &str| {
        if w.is_empty() || w.len() > 4 || !w.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        w.parse::<u32>().ok()
    };
    let (d, m, y) = match words.as_slice() {
        [a, b] => match (num(a), month(b), month(a), num(b)) {
            (Some(d), Some(m), _, _) | (_, _, Some(m), Some(d)) => (d, m, None),
            _ => return None,
        },
        [a, b, c] => match (num(a), month(b), month(a), num(b), num(c)) {
            (Some(d), Some(m), _, _, Some(y)) | (_, _, Some(m), Some(d), Some(y)) => (d, m, Some(y)),
            _ => return None,
        },
        _ => return None,
    };
    let m = u32::try_from(m).ok()? + 1;
    if let Some(y) = y {
        return day_of_ymd(y, m, d);
    }
    let (year, _, _) = ymd_of(today);
    [year, year.saturating_sub(1)].into_iter().filter_map(|y| day_of_ymd(y, m, d)).find(|day| *day <= today)
}

/// The day of a civil date, or `None` for one that doesn't exist or is
/// before 1970 (Howard Hinnant's `days_from_civil`).
fn day_of_ymd(y: u32, m: u32, d: u32) -> Option<u32> {
    if !(1..=12).contains(&m) || d == 0 || y < 1970 {
        return None;
    }
    let leap = y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    if d > *days.get(usize::try_from(m - 1).ok()?)? {
        return None;
    }
    let (y, m, d) = (i64::from(y) - i64::from(m <= 2), i64::from(m), i64::from(d));
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    u32::try_from(era * 146_097 + doe - 719_468).ok()
}

/// The civil date of day `day` (Howard Hinnant's `civil_from_days`).
fn ymd_of(day: u32) -> (u32, u32, u32) {
    let z = i64::from(day) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (u32::try_from(y).unwrap_or(1970), u32::try_from(m).unwrap_or(1), u32::try_from(d).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2026-11-14 is day 20,771.
    const NOV_14: u32 = 20_771;

    /// A search's text: a height, a date, an ID or address, a key code, a
    /// prefix; digits alone are never a prefix.
    #[test]
    fn a_search_reads_each_kind_of_text() {
        let f = FindText::of(" 58,431 ", NOV_14);
        assert_eq!((f.height, f.prefix, f.code), (Some(58_431), None, None));
        let f = FindText::of("12345678", NOV_14);
        assert_eq!((f.height, f.code.as_deref(), f.prefix), (Some(12_345_678), Some("12345678"), None));
        let id = format!("0x{}", "Ab".repeat(32));
        assert_eq!(FindText::of(&id, NOV_14).id, Some(id.to_ascii_lowercase()));
        let a = format!("0X{}", "c0".repeat(20));
        assert_eq!(FindText::of(&a, NOV_14).address, Some(format!("0x{}", "c0".repeat(20))));
        assert_eq!(FindText::of("0x5eed", NOV_14).prefix.as_deref(), Some("5eed"));
        assert_eq!(FindText::of("5eed", NOV_14).prefix.as_deref(), Some("5eed"));
        assert_eq!(FindText::of("5eed", NOV_14).height, None);
        assert_eq!(FindText::of("0x5ee", NOV_14), FindText::default(), "too short");
        assert_eq!(FindText::of("e90b4417", NOV_14).code.as_deref(), Some("e90b4417"));
        assert_eq!(FindText::of("hello", NOV_14), FindText::default());
        assert_eq!(FindText::of("2026-11-14", NOV_14).day, Some(NOV_14));
        // A whole ID or address pasted without its 0x.
        assert_eq!(FindText::of(&"Ab".repeat(32), NOV_14).id, Some(format!("0x{}", "ab".repeat(32))));
        let bare = FindText::of(&"c0".repeat(20), NOV_14);
        assert_eq!((bare.address, bare.prefix), (Some(format!("0x{}", "c0".repeat(20))), None));
    }

    /// Dates in the forms the search takes; without a year the latest at or
    /// before today; a date that doesn't exist names no day.
    #[test]
    fn a_date_names_its_day() {
        assert_eq!(day_of_text("1970-01-01", NOV_14), Some(0));
        assert_eq!(day_of_text("2026-11-14", 0), Some(NOV_14));
        assert_eq!(day_of_text("14 Nov", NOV_14), Some(NOV_14));
        assert_eq!(day_of_text("Nov 14", NOV_14), Some(NOV_14));
        assert_eq!(day_of_text("14 november 2026", 0), Some(NOV_14));
        assert_eq!(day_of_text("Nov 14, 2026", 0), Some(NOV_14));
        assert_eq!(day_of_text("15 Nov", NOV_14), Some(NOV_14 + 1 - 365), "last year's");
        assert_eq!(day_of_text("2024-02-29", 0).map(ymd_of), Some((2024, 2, 29)));
        for bad in ["2026-02-30", "2025-02-29", "31 Apr", "14 Nox", "14", "Nov", "2026-1-", "1 2 3"] {
            assert_eq!(day_of_text(bad, NOV_14), None, "{bad}");
        }
        for day in [0, 11_016, 11_017, 20_771, 30_000] {
            let (y, m, d) = ymd_of(day);
            assert_eq!(day_of_ymd(y, m, d), Some(day));
        }
    }
}
