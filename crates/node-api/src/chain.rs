//! The local API's chain JSON: what a validator's page reads about the
//! 6529 chain, its awards and its transfers, and the drafts a holder's
//! wallet signs. The validator's page reads exactly these shapes, and
//! `tests/chain_api.rs` holds one sample of each route as the contract.
//!
//! | Route | Body |
//! | --- | --- |
//! | `GET /api/v1/chain` | [`ChainView`] |
//! | `GET /api/v1/awards` | [`AwardsView`] |
//! | `GET /api/v1/awards/days?from=N&to=M` | [`AwardDays`] (at most 64 days) |
//! | `GET /api/v1/awards/network/days?from=N&to=M&limit=L` | [`NetworkDays`] (at most 64 days) |
//! | `GET /api/v1/awards/network/day/{d}?after=R&limit=L` | [`NetworkDay`] (at most 1,000 keys) |
//! | `GET /api/v1/awards/network/day/{d}/blocks?after_slot=S&limit=L&proposer=A` | [`NetworkBlocks`] (at most 240 blocks; with `proposer`, only that account's) |
//! | `GET /api/v1/transfers?before=ID&limit=N` | [`TransferList`] |
//! | `GET /api/v1/transfers/{id}` | [`Transfer`] |
//! | `GET /api/v1/address/{address}` | [`AddressView`] |
//! | `POST /api/v1/transfers/draft` | [`TransferDraftRequest`] in, [`TransferDraft`] out |
//! | `POST /api/v1/transfers` | [`SignedDraft`] in, [`Submitted`] out, or 409 with [`Refusal`] |
//! | `POST /api/v1/chain/storage-offer` | [`StorageOffer`] in, [`StorageQueued`] out, local and opt-in only |
//! | `GET /api/v1/chain/me` | [`ChainMe`] |
//! | `GET /api/v1/chain/authorization?wallet=A` | [`AuthorizationView`] |
//! | `POST /api/v1/chain/authorization/draft` | [`AuthorizationDraftRequest`] in, [`AuthorizationDraft`] out |
//! | `POST /api/v1/chain/authorization` | [`SignedDraft`] in, [`AuthorizationSubmitted`] out, or 409 with [`Refusal`] |
//! | `GET /api/v1/chain/find`, `/chain/block/{id}`, `/chain/tx/{id}`, `/chain/account/{account}`, its `/transfers` and its `/txs` | the block explorer's ([`explorer`]) |
//! | `GET /api/v1/chain/days` | [`ChainDays`]: the TDH days the chain agrees on ([`days`]) |
//! | `POST /api/v1/chain/eth/prove` | [`EthProveRequest`] in, [`EthProve`] out: the drafts that put an Ethereum account, its slots or a receipt's log on the chain, from this node's own Ethereum source ([`eth_prove`]; API mode's `POST /v1/eth/prove` the same, rate-limited) |
//! | `GET /api/v1/chain/id/{route}`, `POST /api/v1/chain/id/draft`, `POST /api/v1/chain/id/submit` | identities on the chain: API mode's routes and JSON over this node's own state ([`ChainApi::identity_route`], [`ID_ROUTES`]) |
//! | `POST /api/v1/chain/id/docs/statement`, `POST /api/v1/chain/id/docs/profile`, `GET` and `DELETE /api/v1/chain/id/docs/{id}` | the node's document store ([`crate::docs`]): a statement's document and nonce, an identity's profile document ([`ChainApi::docs_route`], [`docs_route_open`]) |
//! | `GET`, `POST /api/v1/chain/id/hold`, `POST /api/v1/chain/id/hold/cancel` | signed transactions the node sends through `chain/id/submit` at their time (node-ui's `hold`): the transactions in memory while it runs, never on disk; the txIds of cancelled or sent ones in the data folder until their window ends |
//!
//! A submit (`chain/id/submit`, API mode's `/v1/submit`) answers 503 only
//! when nothing was relayed: a frozen snapshot (it takes no transaction),
//! no chain state yet, no rule set at the next slot, no pool to reach (no
//! driver), the driver's inbox full (the relay not queued), or a driver
//! that runs no pool (it answers that it holds nothing). A client sends the same signed bytes again after a 503. Once
//! the pool may have taken the transaction the answer is 200 (taken), 422
//! (refused, nothing kept) or 504 (no answer in time: ask
//! `GET .../tx/{txId}` before sending again), never 503 (chain-api
//! `api_mode::draft::submit`; its test
//! `submit_answers_503_only_before_anything_is_relayed`).
//!
//! Reads follow the local API's read rule: open on loopback, a session or
//! the admin token on a LAN bind. Writes need the admin token, or a
//! session with its CSRF token and the page's Origin, as `control` does;
//! so do the document routes' writes and deletes.
//!
//! The JSON's rules:
//! - Amounts are [`Amount`]: base units (18 decimals) as decimal strings,
//!   never JSON numbers.
//! - Times are Unix milliseconds as JSON numbers.
//! - Days are cycle day numbers, each with its `date`, written `2026-11-22`.
//!   A cycle day is the UTC day since 1970, so a day field that comes
//!   without a `date` of its own (`first_day`, `last_day`, `paid_day`, the
//!   roster's days) starts at day x 86,400,000 ms.
//! - Hashes, addresses and keys are `0x` and lowercase hex, always full
//!   length.
//! - An unknown value is `null`, never left out.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

pub mod approval_prove;
pub mod days;
pub mod eth_prove;
pub mod evidence;
pub mod explorer;
pub use days::*;
pub use eth_prove::*;
pub use evidence::*;
pub use explorer::*;

/// An amount of the chain's currency in base units, as a decimal string.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(pub u128);

impl Serialize for Amount {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Amount {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Amount, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Amount;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a decimal string of base units")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Amount, E> {
                // Digits only: no sign, no space, no leading `+`, which
                // `u128::from_str` would take.
                if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(E::custom("an amount is a decimal string of digits"));
                }
                s.parse().map(Amount).map_err(|_| E::custom("an amount above 2^128 - 1"))
            }
        }
        d.deserialize_str(V)
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// `GET /api/v1/chain`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainView {
    pub state: ChainState,
    /// Why the chain is `stopped` or `off`; null in every other state.
    pub reason: Option<ChainReason>,
    /// The rule version in force at the next slot: a draft's
    /// `TxHeader.ruleVersion`.
    pub rule_version: u32,
    /// Whether rule version 12's single-wallet default seat runs at the next
    /// slot or is scheduled by this node's release for a later one (the
    /// identity read's `seatDefault`). Absent, false, otherwise and from a
    /// node before it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub seat_default: bool,
    /// NETWORK_ID, the "6529 Network" EIP-712 domain's salt, which every
    /// chain authorization signs; null until a release announces the chain.
    /// Signing for the chain is open exactly when it is set: before entry 0
    /// for a first roster with holders, while `start_day` may still be null.
    pub network_id: Option<String>,
    /// registryDomain, the "6529 Validator" EIP-712 domain's salt.
    pub registry_domain: String,
    /// Whether this computer proposes blocks in its turns: a computer
    /// with a key whose chain runs, at home over Tor too.
    pub proposes: bool,
    /// Why it doesn't; null while it does. Null since rc.18 (see
    /// [`ProposesWhy`]).
    pub proposes_why: Option<ProposesWhy>,
    /// The chain's first day, from its genesis; null while no genesis is
    /// set (an empty genesis slot), when `state` is `before_start` and the
    /// page names no day.
    pub start_day: Option<u32>,
    pub start_date: Option<String>,
    /// The chain's first slot's start, Unix ms, from its genesis (T0): the
    /// time the page names before the chain starts. Null while no genesis
    /// is set. A node before this field reads as null.
    #[serde(default)]
    pub start_time: Option<u64>,
    /// Null before the chain starts.
    pub head: Option<BlockPoint>,
    /// Null until a checkpoint finalizes.
    pub finalized: Option<FinalPoint>,
    /// The safe block, as Ethereum's "safe" tag: the block of fork choice's
    /// justified checkpoint, which more than two thirds of the validators'
    /// weight voted for, or, while this computer's head trails fork choice
    /// (a catch-up, or the pass that takes a new checkpoint), the highest
    /// block of the head's chain that block is built on. Every block on the
    /// head's chain at or below it is safe, final ones too, and it is at or
    /// above `finalized`. It moves back when fork choice moves its justified
    /// checkpoint to another branch (the "justified-branch" alert), to where
    /// the branches part, and at a restart with no alert: when the restore
    /// sets aside a written justified checkpoint that is off the finalized
    /// one's chain, or the node takes a release's checkpoint. Unlike a
    /// final block, a safe one
    /// can still leave the chain that way, but only if validators with more
    /// than a third of the weight vote against fork choice, or the network
    /// splits. Null until a checkpoint above the chain's first block is
    /// justified, and from a node before rc.26.
    #[serde(default)]
    pub safe: Option<SafePoint>,
    /// Null unless `state` is `catching_up`.
    pub catch_up: Option<CatchUp>,
    pub slot_ms: u64,
    pub epoch_slots: u64,
    /// The typical time from a block to its finality.
    pub final_after_ms: u64,
    /// The typical time from a block until it is safe: one epoch less than
    /// `final_after_ms`, since a checkpoint is final when the next epoch's
    /// is justified (CHAIN-SPEC 8.4). 0 from a node before rc.26.
    #[serde(default)]
    pub safe_after_ms: u64,
    pub currency: Currency,
    /// The $6529 switch, once a release carries it. It stays after the
    /// switch has happened.
    pub switch: Option<Switch>,
    pub rules: VestRules,
    pub fees: Fees,
    /// The head state's record count: every record in its app and
    /// registration trees (CHAIN-SPEC 5.4). Rule version 1's read prices
    /// hold up to a design state size, and 6529 watches this count to have
    /// a re-price release out in time. Null before the chain starts.
    pub state_records: Option<u64>,
    /// The rule schedule's entries this release carries that aren't in
    /// force yet at the head's next slot, in order (P61 3.3): the rule
    /// changes coming, each on its day. Empty when none is. A node before
    /// rc.18 leaves it out, which reads as empty.
    #[serde(default)]
    pub pending: Vec<PendingRules>,
    /// How this node's sync and its serving stand, for diagnosis; null
    /// before the chain's engine is wired. A node before rc.18 leaves it
    /// out, which reads as null.
    #[serde(default)]
    pub sync: Option<ChainSyncCounts>,
    /// This computer's own proposer turns in the current epoch and the two
    /// before, by slot: each turn the planner drew for its keys, and, an
    /// epoch after its slot, what came of it. Empty with no keys, and
    /// before the chain's duties run. A node before rc.18 leaves it out,
    /// which reads as empty.
    #[serde(default)]
    pub own_turns: Vec<OwnTurn>,
    /// This computer's own proposer turns judged in the last day, or since
    /// this run's first pass when that is less: how many, how many made no
    /// block, and why. Null with no keys, before the chain's duties run,
    /// and from a node before 0.31.1, which leaves it out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub own_turns_day: Option<OwnTurnsDay>,
    /// The upload a day, in bytes on Tor's wire, that hiding which blocks
    /// are this computer's adds at home over Tor (Settings > Privacy,
    /// `[tor] hide_block_turns`): [`hide_block_turns_upload`] of the rules
    /// in force, 100,661,760 at rule version 1, which the page shows as
    /// about 100 MB. 0 while no rules are known, and from an older build.
    #[serde(default)]
    pub hide_block_turns_upload: u64,
    /// The chain fetched again from this release's chain checkpoint at this
    /// start, its store set aside: why, the words status and the page show,
    /// and since when. Null otherwise, and once the chain is live again. A
    /// node before rc.20 leaves it out, which reads as null.
    #[serde(default)]
    pub refetch: Option<RefetchNote>,
    /// When the chain takes in TDH days (its switch slot, rc.21), and
    /// whether this computer can follow it then. Null on a chain that takes
    /// them at once, and from a node before rc.21.
    #[serde(default)]
    pub tdh_days: Option<TdhDays>,
}

/// When the chain takes in TDH days, and whether this computer follows
/// (`ChainView::tdh_days`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TdhDays {
    /// The switch slot's start, Unix ms; null when the switch never comes.
    pub from_ms: Option<u64>,
    /// Whether this computer holds every TDH day the chain will apply from
    /// its first through the newest it computed, its own or worked out again:
    /// true, it follows the chain from the switch; false, a day can't be
    /// worked out again here and it waits for a later release; null until
    /// the backfill has looked.
    pub follows: Option<bool>,
    /// While `follows` is false: the first day this computer can't work
    /// out again, and why, in the log's words.
    #[serde(default)]
    pub missing: Option<String>,
}

/// Why a restart fetches the chain again from the release's chain
/// checkpoint, its store set aside (`ChainView::refetch`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Refetch {
    /// Off for 2.7's bound or more (6 days at launch), on a store older than
    /// the release's checkpoint.
    OffLong,
    /// The store's chain didn't match the release's: its finalized chain off
    /// the release chain, a gap in it, or the checkpoint's block judged
    /// invalid.
    Mismatch,
}

impl Refetch {
    /// The words status and the page show while the chain is fetched again.
    pub fn words(self) -> &'static str {
        match self {
            Refetch::OffLong => "Your validator was off for more than 6 days, so it is fetching the chain again.",
            Refetch::Mismatch => {
                "Your validator's copy of the chain didn't match this release, so it is fetching the chain again."
            }
        }
    }
}

/// `ChainView::refetch`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefetchNote {
    pub why: Refetch,
    /// [`Refetch::words`].
    pub words: String,
    /// When the store was set aside, Unix ms.
    pub since: u64,
}

/// GET /chain's `sync`: what a stall between nodes is read from.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainSyncCounts {
    /// The peers sync rests now: asked nothing, 10 minutes after its
    /// requests of one kind got no answer or a wrong one, as long as its
    /// false claim stands after a claimed checkpoint it didn't give. A peer
    /// that refuses, as one whose chain is still opening does, isn't
    /// rested.
    pub rested_peers: u32,
    /// The chain requests from peers this node refused since it started:
    /// most while its own chain opened, before its engine ran.
    pub refused_requests: u64,
}

/// One of this computer's proposer turns (`ChainView::own_turns`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnTurn {
    pub slot: u64,
    pub epoch: u64,
    /// The key's first 4 bytes in hex, no `0x`; null for a block built in
    /// a slot no plan gave.
    pub key: Option<String>,
    pub outcome: TurnOutcome,
    /// The block's root's first 4 bytes in hex, no `0x`: the one made, the
    /// one built, or the chain's at the slot; null with none.
    pub block: Option<String>,
    /// What happened, in words, for every outcome but `made` and `to_come`.
    pub why: Option<String>,
    /// Why it made no block, as this computer can tell: set for `missed`,
    /// `not_counted` and `second_computer` once judged. Left out while
    /// null, and by a node before 0.31.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<TurnWhy>,
    /// When its turn began, Unix ms (the chain's clock). Left out while
    /// null, and by a node before 0.31.1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

/// Why an own turn made no block, as this computer can tell
/// (`OwnTurn::reason`, `OwnTurnsDay::reasons`). Each has words for what
/// happened and what to do ([`crate::chain_off::turn_why`],
/// [`crate::chain_off::turn_todo`]). The first fifteen are turns missed,
/// which CHAIN_TURNS_MISSED counts; the rest are not counted.
///
/// The JSON is an object with `code` and, for the times of a turn too
/// late, their fields in ms; a code a later release adds reads as
/// `unknown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case")]
pub enum TurnWhy {
    /// Too late: the work that reached the turn began `at_ms` into it, past
    /// the `send_ms` a block is sent within.
    StartedLate { at_ms: u64, send_ms: u64 },
    /// Too late: the chain's work before the proposer in the turn took
    /// `took_ms` and ended `end_ms` into the turn, past `send_ms`.
    BusyBefore { took_ms: u64, end_ms: u64, send_ms: u64 },
    /// Too late: the build took `took_ms` and ended `end_ms` into the
    /// turn, past `send_ms`.
    SlowBuild { took_ms: u64, end_ms: u64, send_ms: u64 },
    /// Too late, with no times.
    Late,
    /// The head was at or past the turn when the proposer got to it.
    ChainMovedOn,
    /// Built, and the chain holds no block at the turn.
    NotKept,
    /// Built, and the chain holds another proposer's block at the turn.
    OtherBlock,
    /// Built, and the chain holds the turn's backup's block (8.2).
    BackupTaken,
    /// The head never reached the turn.
    FellBehind,
    /// No pass of the chain's duties ran while the turn lasted.
    DidNotRun,
    /// The key's signer held it until its start floor is written.
    KeyWaiting,
    /// The key's signer refused.
    KeyRefused,
    /// The block couldn't be built.
    BuildFailed,
    /// The head was below the finalized checkpoint.
    OldChain,
    /// The proposer ran in the turn and noted nothing.
    NoReason,
    /// Not counted: the clock wasn't trusted (CLOCK says why).
    ClockOff,
    /// Not counted: this computer didn't follow the chain yet.
    CatchingUp,
    /// Not counted: a block waiting for a TDH day's lists on the head
    /// (rule version 5) stops the node's blocks and votes.
    ListsWait,
    /// Not counted: the head's chain gave the turn to another key.
    OtherKey,
    /// Not counted: the turn came before this run's first pass.
    BeforeStart,
    /// Not counted: built, and the turn went final before it was judged.
    CheckedLate,
    /// Not counted: a block by this key that this computer didn't build
    /// (CHAIN_KEY_ELSEWHERE says what to do).
    SecondComputer,
    /// A code a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

impl TurnWhy {
    /// Whether a turn with this reason counts as missed for
    /// CHAIN_TURNS_MISSED and [`OwnTurnsDay`].
    pub fn missed(&self) -> bool {
        !matches!(
            self,
            TurnWhy::ClockOff
                | TurnWhy::CatchingUp
                | TurnWhy::ListsWait
                | TurnWhy::OtherKey
                | TurnWhy::BeforeStart
                | TurnWhy::CheckedLate
                | TurnWhy::SecondComputer
                | TurnWhy::Unknown
        )
    }

    /// Whether it was too late to send, with or without its times.
    pub fn late(&self) -> bool {
        matches!(
            self,
            TurnWhy::StartedLate { .. } | TurnWhy::BusyBefore { .. } | TurnWhy::SlowBuild { .. } | TurnWhy::Late
        )
    }

    /// The reason without its times: two turns too late for the same
    /// part of the work are one reason in [`OwnTurnsDay::reasons`].
    pub fn kind(&self) -> std::mem::Discriminant<TurnWhy> {
        std::mem::discriminant(self)
    }
}

/// Own turns judged in a window (`ChainView::own_turns_day`): the last
/// day, or since this run's first pass when that is less.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnTurnsDay {
    /// Where the window starts, Unix ms (the chain's clock).
    pub since: u64,
    /// Whether that is this run's first pass, less than a day ago.
    pub since_start: bool,
    /// The turns counted: those made and those missed.
    pub turns: u32,
    /// Those missed: no block of this computer's on the chain.
    pub missed: u32,
    /// Why the missed ones made no block, most first, each with how
    /// many: a reason's times are its latest turn's.
    pub reasons: Vec<TurnCount>,
}

/// A reason and how many turns it stands for ([`OwnTurnsDay::reasons`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnCount {
    pub reason: TurnWhy,
    pub count: u32,
}

/// What came of an own turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnOutcome {
    /// Its slot hasn't come.
    ToCome,
    /// Its slot has passed; it is judged an epoch after it, on the chain
    /// as it is then.
    Checking,
    /// The chain's block at the slot is this key's.
    Made,
    /// No block of this computer's is on the chain at the slot: built and
    /// not taken, or not built.
    Missed,
    /// Not counted as missed: skipped for the clock or for a chain not
    /// followed (each with its own alert), before this run started, or
    /// final before it was checked.
    NotCounted,
    /// The chain has a block by this key at the slot that this computer
    /// didn't build: the key may be signing on a second computer.
    SecondComputer,
    /// An outcome a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// A rule schedule entry not in force yet: the rule version from its day
/// on. Its rules are this release's; a release that doesn't carry the
/// entry can't follow the chain from that day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingRules {
    pub rule_version: u32,
    /// The UTC day it starts, at its first second.
    pub day: u32,
    pub date: String,
    /// Its first slot, and that slot's start in Unix ms.
    pub slot: u64,
    pub time: u64,
}

/// What the chain is doing on this computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainState {
    /// The chain's first slot hasn't come yet.
    BeforeStart,
    /// This computer is fetching blocks it lacks, and signs nothing.
    CatchingUp,
    Live,
    /// No peer that serves the chain is connected.
    NoPeers,
    /// Blocks are made, but nothing has finalized for longer than
    /// three times `final_after_ms`.
    Stalled,
    /// This release can't follow the network's blocks (P61 3.3, 8.7).
    Stopped,
    /// The chain engine isn't running on this computer.
    Off,
}

/// Why the chain is `stopped` or `off`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainReason {
    /// `stopped`: the release may need an update.
    ReleaseTooOld,
    /// `off`: the engine stopped after an error.
    Error,
    /// `off`: turned off in config.toml.
    Config,
}

/// Why this computer doesn't propose. No node sends one since rc.18.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProposesWhy {
    /// rc.16 and rc.17 sent this for a home validator over Tor, saying it
    /// skipped its turns. It didn't: it made blocks in its turns as any
    /// validator does. Kept so an older answer still reads.
    TorNoPadding,
}

/// A block on the head's chain.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockPoint {
    pub height: u64,
    pub slot: u64,
    pub time: u64,
    pub root: String,
}

/// The latest finalized checkpoint's block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FinalPoint {
    pub height: u64,
    pub slot: u64,
    pub time: u64,
    pub root: String,
    pub epoch: u64,
    /// The latest TDH day the chain had applied at this block, which a
    /// release's chain checkpoint names. A node before rc.20 leaves it out,
    /// which reads as null; every later one sends it.
    #[serde(default)]
    pub tdh_day: Option<u32>,
}

/// The safe block (`ChainView::safe`): fork choice's justified
/// checkpoint's block, or the highest block of the head's chain it is built
/// on, and that checkpoint's epoch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafePoint {
    pub height: u64,
    pub slot: u64,
    pub time: u64,
    pub root: String,
    pub epoch: u64,
}

/// Progress while catching up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CatchUp {
    pub have: u64,
    /// The best height a peer reported. During a release walk, have counts
    /// linked blocks and target estimates the total using remaining slots.
    /// Both are zero until the checkpoint block arrives.
    pub target: u64,
    /// Null until the node has a rate to estimate it from.
    pub seconds_left: Option<u64>,
}

/// The chain's currency.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Currency {
    pub symbol: String,
    pub asset_id: String,
    pub decimals: u8,
    /// True for $fake6529.
    pub test: bool,
}

/// The $6529 switch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Switch {
    pub day: u32,
    pub date: String,
    pub to_symbol: String,
}

/// The vesting rule's values.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VestRules {
    pub vest_divisor: u32,
    pub vest_dust: Amount,
    /// vestRule (P61 7.4): 1, a daily release of 1/vestDivisor of what is
    /// vesting; 2, from rule version 3, each award in equal parts over
    /// vestDivisor days (D181). 1 from a node that doesn't say.
    #[serde(default = "vest_rule_1")]
    pub vest_rule: u16,
}

fn vest_rule_1() -> u16 {
    1
}

/// Fees for the next slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fees {
    pub base: Vec<BaseFee>,
    /// What a transfer between two addresses both used before is expected
    /// to pay: 145,300 RU of work and its 342 bytes at the head's base fees
    /// (P61 1.3). A sender's first transfer, or one to
    /// an address never credited, costs more, never more than
    /// `transfer_most`.
    pub transfer_estimate: Amount,
    /// The `maxWork` a draft carries now.
    pub transfer_max_work: u64,
    /// The `maxFee` a draft carries now: [`transfer_most`] of CHAIN-SPEC
    /// 6.3's worst case at the current base fees, never of the estimate.
    pub transfer_most: Amount,
    /// The same two figures for a transfer whose fee an allowance pays
    /// (fee mode 1, P61 "Fee sponsors: rule version 11"), as its draft
    /// carries them now: the sponsor's work and state on top of the
    /// transfer's. Left out while the rule set in force doesn't take fee
    /// mode 1 from a wallet alone, and by a node before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transfer_sponsored: Option<SponsoredTransferFees>,
}

/// [`Fees::transfer_sponsored`]: a fee-mode-1 transfer's `maxWork` and
/// `maxFee` now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SponsoredTransferFees {
    pub max_work: u64,
    pub most: Amount,
}

/// The `maxFee` a transfer draft carries, and `GET /chain`'s
/// `fees.transfer_most`: 2.25 times `worst`, rounded down to a base unit.
/// `worst` is CHAIN-SPEC 6.3's worst case at the current base fees, all of
/// the transfer's work and all of its bytes: `maxWork x` the RU base fee
/// `+ 342 x` the bytes base fee, as chain-econ's `Fee::worst` gives it.
///
/// As an Ethereum wallet's `maxFeePerGas`, it is a limit, not a price: a
/// block charges the base fees in force then for the work the transfer
/// used, and the rest of the reserve goes back (6.3). The limit only keeps
/// the transfer in the pools while fees rise: a pool drops it once `worst`
/// passes `maxFee` (6.5). A full block raises each base fee by at most an
/// eighth (6.2: `maxPerBlock` is at most twice `targetPerSlot`, so `U - T
/// <= T`, and the rule sets so far set `changeDenominator` 8), so after `n`
/// full blocks in a row `worst` is at most `(9/8)^n` of what it was: 1.80
/// after 5, 2.03 after 6, 2.28 after 7. 2.25 lasts 6 full blocks, three
/// minutes of 30 s slots; twice would last 5, and rc.20's 1.25 lasted 1.
/// Under a rule set whose full block can raise a base fee by more,
/// chain-api's `transfer_fees` takes the worst case six full blocks give
/// there instead. The node computes the figure the page shows and the one
/// the wallet signs in that one place, so they never differ. Never below
/// `worst`; saturates at the largest amount.
pub fn transfer_most(worst: Amount) -> Amount {
    Amount(worst.0.saturating_mul(2).saturating_add(worst.0 / 4))
}

/// The upload a home over Tor adds a day when it hides which blocks are
/// its own (`[tor] hide_block_turns`, W10), in bytes on Tor's wire: the
/// padded block message every slot of `slot_ms`, a block padded to
/// `block_max_home_bytes` (blockMaxHomeBytes, 0x0202) after its 2-byte
/// length, in a frame with a 2-byte length of its own, to each of two
/// peers. One copy is counted as p2p's `home_block_wire_bytes` counts it
/// (node-net's tests hold the two equal): yamux cuts the frame at 16 KiB,
/// each piece goes with yamux's 12-byte header in a noise frame of its own
/// (a 2-byte length and a 16-byte tag), and Tor sends each as cells of 498
/// data bytes, 514 on the wire. At rule version 1, 34 cells a copy, two
/// copies, 2,880 slots: 100,661,760 bytes, about 100 MB. 0 for slots of
/// 0 ms.
pub fn hide_block_turns_upload(block_max_home_bytes: u32, slot_ms: u64) -> u64 {
    const YAMUX_SPLIT: u64 = 16 * 1024;
    const FRAMING: u64 = 12 + 2 + 16;
    const CELL_DATA: u64 = 498;
    const CELL: u64 = 514;
    const COPIES: u64 = 2;
    const DAY_MS: u64 = 86_400_000;
    if slot_ms == 0 {
        return 0;
    }
    let mut rest = 2 + 2 + u64::from(block_max_home_bytes);
    let mut cells = 0;
    while rest > 0 {
        let piece = rest.min(YAMUX_SPLIT);
        cells += (piece + FRAMING).div_ceil(CELL_DATA);
        rest -= piece;
    }
    cells * CELL * COPIES * (DAY_MS / slot_ms)
}

/// One fee resource's base fee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BaseFee {
    pub resource: u8,
    pub kind: ResourceKind,
    pub per_unit: Amount,
}

/// What a fee resource meters.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Bytes,
    Ru,
}

/// `GET /api/v1/awards`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardsView {
    /// The address awards are credited to.
    pub account: String,
    pub kind: AccountKind,
    pub role: Role,
    pub spendable: Amount,
    pub vesting: Amount,
    /// The account's next payout of vested awards: null when nothing is
    /// vesting, or the account is on neither of the settle's lists.
    pub next_payout: Option<NextPayout>,
    /// Under vestRule 2 (P61 7.4, D181, from rule version 3): when what is
    /// vesting now is released, from each bucket's VestEntries. Left out
    /// under vestRule 1, where the page computes it from `vesting` and
    /// GET /chain's `rules`, and by a node before rc.18, which reads as
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<Projection>,
    /// The account's place on the roster.
    pub roster: RosterRun,
    /// Null before the chain's first day.
    pub today: Option<Today>,
    pub totals: Totals,
    /// The first day the node's own ledger covers, when that is after the
    /// chain's first day; null when `totals` and `/awards/days` cover every
    /// day. A node that rebuilt a damaged index from its stored blocks, or
    /// whose index starts after the chain's first day, has no settle units
    /// or transaction results for the days before it, so the page says the
    /// totals run "since" this day.
    pub totals_from_day: Option<u32>,
    /// Null when the chain holds no incident against the account.
    pub incident: Option<Incident>,
    pub as_of: AsOf,
    pub keys: Vec<AwardKey>,
}

/// The kind of account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    Address,
    Identity,
}

/// This computer's part in the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// This computer signs for the account.
    Signer,
    Watcher,
    /// Only once exclusion for chain faults is on.
    Excluded,
}

/// The account's next payout. `day`, `first_day`, `last_day` and
/// `expected` are CHAIN-SPEC 7.4's `settle.next_payout` (the network
/// draft A): the walk that pays the account's pending days next, and the
/// days it pays. It follows from state alone, assuming the chain keeps up,
/// a walk a day, and the lists keep their lengths. `date`, `time` and
/// `amount` are the node's, from the same walk.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NextPayout {
    /// The payout's day: a walk of days up to d starts on day d + 1.
    pub day: u32,
    pub date: String,
    /// The settle's start at the earliest: the first block of the walk
    /// that pays it, as `today.settles_at` is for the next walk (on a day
    /// the award rule covers, after the TDH day after `last_day` applies).
    /// For the walk under way it has passed already, and the account's own
    /// turn can come in a later block of that walk.
    pub time: u64,
    /// The releases the payout holds: the sum of the releases of
    /// `first_day` to `last_day`. The fees the account's buckets earned go
    /// in the same credit and are not in it.
    pub amount: Amount,
    /// The first day whose release the payout holds.
    pub first_day: u32,
    /// The last day whose release the payout holds. A payout can hold
    /// several days: off the roster, after a rejoin, or in a walk that
    /// catches up a gap.
    pub last_day: u32,
    /// True off the roster: `day`, `date`, `time`, `last_day` and `amount`
    /// are then the best-effort walk's estimate, not fixed. A slower walk
    /// means a later day, more days and a larger sum. False on the
    /// settle's list.
    pub expected: bool,
}

/// What is vesting now is released by each day ahead if nothing more is
/// earned, under vestRule 2: day by day, what the account's VestEntries
/// release (P61 7.4, D181).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Projection {
    /// The first day counted: the head's day, whose release the next
    /// morning's payout holds.
    pub from_day: u32,
    /// What is released by each day from `from_day` on, cumulative: the
    /// n-th figure (from 0) holds the releases of every day of the account
    /// not settled yet through day `from_day + n`, so the first also holds
    /// any pending days before `from_day`. Each day's release reaches the
    /// wallet the next morning, on the roster. The list ends on the last
    /// day anything vesting now is released, when the last figure is all of
    /// `vesting`; after 182 days; or, for a test currency, on the last day
    /// whose release is paid before the switch (P61 3.6). Empty when
    /// nothing is released in that time.
    pub released: Vec<Amount>,
}

/// The account's place on the roster (CHAIN-SPEC 8.1), so the page can
/// say when it left and when it came back. `on` and `last_vote_day` are
/// read from the head's state. `since_day` and `left_day` come from the
/// node's index of roster fixes, since state keeps only about a week of
/// Roster records (8.1's retention).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterRun {
    /// The account is on today's roster.
    pub on: bool,
    /// The first day of its current run on the roster: the day it came
    /// back, after a rejoin. Null while off, and while on when the node's
    /// index doesn't reach back to the run's start (a node started after
    /// it).
    pub since_day: Option<u32>,
    /// The day of its keys' latest counted vote: `ValidatorAuth.lastVoteMs`,
    /// the slot time of their latest vote with `w` above 0, as a day. Null
    /// until its keys vote. That includes an account the anchor applied,
    /// whose `lastVoteMs` is T0 until then.
    pub last_vote_day: Option<u32>,
    /// The first day of its current run off the roster, whatever the
    /// cause. The usual cause is the lease. A day's roster is fixed at
    /// about 22:00 the day before, and it leaves out an account whose
    /// `leaseMs` (7 days at launch), counted from the later of its last
    /// authorization and its latest counted vote, has ended by then. So
    /// after a last vote on day V the account is off from day V + 8, or
    /// from V + 9 when the vote came after the fix's time of day. Weight
    /// 0, an admission that stops before it, all its keys dropped, or an
    /// exclusion also leave it off. Null while on, and while off when the
    /// node's index doesn't reach back to the run's start.
    pub left_day: Option<u32>,
    /// The day of the account's latest rejoin by its own key (rule version
    /// 2's kind 3), null before that rule or with none. With `on` false and
    /// no vote since it (`last_vote_day` null or before it), the validator
    /// rejoined and lapsed again without a vote reaching the chain.
    pub rejoined_day: Option<u32>,
    /// Whether a counted vote of the account came after its latest
    /// authorization or rejoin (`ValidatorAuth.lastVoteMs` above
    /// `authorizedMs`), which its own key's rejoin needs under rule
    /// version 2 (8.1's kind 3). False off the roster: it can't rejoin by
    /// itself until a new authorization seats it. Null with no
    /// authorization naming keys, and from a node before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voted_since_joined: Option<bool>,
    /// Whether the account is on the chain's candidate list
    /// (`ValidatorAuth.candidateAt` above 0): in line for the next day's
    /// roster, fixed each day (22:00 UTC at launch). Off the roster and on
    /// the list with no vote since it joined, it has just joined or
    /// rejoined, and waits for that roster. Null with no authorization
    /// naming keys, and from a node before this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listed: Option<bool>,
}

/// Today so far.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Today {
    pub day: u32,
    pub date: String,
    pub blocks: u32,
    pub votes: u32,
    /// The award so far at today's issuance; an estimate until the day
    /// settles.
    pub estimate: Amount,
    /// When the day's settle starts at the earliest, Unix ms: its votes'
    /// window closed (7.5), and, on a day the award rule covers, the block
    /// after the one that applies the next TDH day, which the node expects
    /// no sooner than about 00:15 UTC that day (its Ethereum blocks final),
    /// and, while that day is pending, no sooner than the head's next slot.
    /// Not a promise: an empty slot, or a walk capped at awardWalkDaysMax
    /// after a TDH stall, makes it later.
    pub settles_at: u64,
}

/// Totals since the first day.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub earned: Amount,
    pub released: Amount,
    pub fees_earned: Amount,
    pub received: Amount,
    pub sent: Amount,
    pub fees_paid: Amount,
    pub forfeited: Amount,
}

/// A chain fault the chain recorded against the account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub day: u32,
    pub date: String,
    pub kind: IncidentKind,
    pub evidence_height: u64,
    /// The key's code.
    pub key: String,
}

/// Which fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IncidentKind {
    DoubleVote,
    SurroundVote,
    DoubleProposal,
}

/// The state the figures were read from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AsOf {
    pub height: u64,
    pub time: u64,
    #[serde(rename = "final")]
    pub final_: bool,
}

/// One of the account's keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardKey {
    /// The 8-hex key code: the last 4 bytes of the public key.
    pub code: String,
    /// The computer's name, or null for a key on another computer.
    pub name: Option<String>,
    /// The key's part of the account's latest award, with 4 decimals.
    pub share: String,
}

/// `GET /api/v1/awards/days`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardDays {
    pub account: String,
    /// Newest first; at most 64.
    pub days: Vec<AwardDay>,
}

/// One settled day of the node's own ledger.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardDay {
    pub day: u32,
    pub date: String,
    /// The symbol the day's amounts are in.
    pub currency: String,
    pub award: AwardParts,
    /// The blocks the account proposed that day; null when the node's
    /// ledger doesn't cover the day's blocks whole (blocks a rebuild read
    /// from their bytes carry no proposer, so the days before
    /// `AwardsView.totals_from_day` can't say).
    pub blocks: Option<u32>,
    pub released: Amount,
    pub fees: Amount,
    pub forfeited: Amount,
    /// The fees the day's payout credits carried (`payoutCreditFee` each).
    pub credit_fees: Amount,
    pub vesting_after: Amount,
    pub settled_height: u64,
    #[serde(rename = "final")]
    pub final_: bool,
    /// How long this computer wasn't running the validator that day, from
    /// the node's own record of running; null when that record doesn't
    /// cover the whole day (the day began before the node's first recorded
    /// run, or the record was lost), never 0 for "ran all day" then.
    pub off_ms: Option<u64>,
    /// The day of the block that paid this day's release, from the node's
    /// index (CHAIN-SPEC 7.4: "a past payout's day is the block that paid
    /// it"). A settled day is paid in the same unit that settles it, so
    /// null means no block paid it: its release and fees were both 0, and
    /// the settle made no credit (7.5). A payout can hold several days
    /// (off the roster, after a rejoin, or in a walk that catches up a
    /// gap), and they share its `paid_day`.
    pub paid_day: Option<u32>,
}

/// A day's award and its two halves.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwardParts {
    pub total: Amount,
    pub blocks_part: Amount,
    pub votes_part: Amount,
}

/// `GET /api/v1/transfers`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferList {
    /// At most `limit` rows, but a page never splits a batch payment's rows
    /// (`Transfer::batch_of`): a page can hold up to 31 rows more than
    /// `limit`.
    pub transfers: Vec<Transfer>,
    pub more: bool,
    /// When `more`: the `before` that pages on, the last transaction this
    /// page walked past. A page leaves out other assets' transfers (rule
    /// version 12), so it can end on one of those, or hold none of the
    /// currency's at all; a client pages from here, never from its last
    /// row. Absent from an older node, and when nothing follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<String>,
}

/// One transfer this account sent or received: an item of
/// `GET /api/v1/transfers`, and the body of `GET /api/v1/transfers/{id}`.
/// For a batch payment this account sent, `GET /api/v1/transfers/{id}`
/// gives its first payment's row: `amount` and `counterparty` are that
/// payment's, not the batch's, and `batch_of` says how many it made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transfer {
    /// The txId.
    pub id: String,
    pub dir: Direction,
    pub counterparty: String,
    pub amount: Amount,
    /// Null until the transfer is in a block. A BATCH_TRANSFER is a row
    /// per output, all with its id and its one fee: a sum of fees counts
    /// each id's fee once.
    pub fee: Option<Amount>,
    pub max_fee: Amount,
    pub state: TransferState,
    /// Null until the transfer is in a block.
    pub height: Option<u64>,
    pub time: u64,
    /// When its block became final, by the chain's time. Null until then,
    /// and on a final row whose block the node finalized while rebuilding
    /// or catching up its records, which don't say when.
    pub final_time: Option<u64>,
    /// When the node expects the transfer to be final; null once it is,
    /// when it can't be, and once the node's time has passed it with the
    /// block still not final (finality is late).
    pub final_eta: Option<u64>,
    /// Its block is at or below the safe block (`ChainView::safe`): true
    /// for a `final` row too, and for a `failed` one in a safe block. False
    /// until it is in a block, and from a node before rc.26.
    #[serde(default)]
    pub safe: bool,
    /// Set for `refused` and `failed`, and for a `waiting_for_block` row
    /// this node's pool dropped for a reason every pool shares: fees rose
    /// past its `maxFee`, the wallet no longer holds its reserve, or its
    /// hour is over. It reads waiting until the chain's time ends it, since
    /// a block may still take it, but the words say why it most likely
    /// won't go out. A resend takes its nonce, so at most one of the two
    /// lands.
    pub error: Option<Refusal>,
    /// Whether the node recorded the transfer's result and fee. Always
    /// present; false only on a row the node rebuilt from stored blocks,
    /// which hold no execution results: such a row reads `final` with
    /// `fee` null, and the page says the result and fee weren't recorded,
    /// never that it was sent or failed.
    pub result_recorded: bool,
    /// Where the transfer's credit waits for its recipient ([`Held`]); null
    /// for a credit that landed at once, and where the node didn't record
    /// it (a rebuilt row, a node before 0.30.1).
    #[serde(default)]
    pub held: Option<Held>,
    /// True where the credit could have been held (a transfer from an
    /// address account to an address, or a payment of a batch, not failed,
    /// under a rule set that holds transfers) and the node doesn't know
    /// whether it was: its block's held rows weren't recorded (a block a
    /// release before them kept, a rebuild that lost them) or didn't line
    /// up. `held` null then says nothing. It is set on the safe side: a
    /// credit that would have landed at once (a recipient that had used the
    /// chain, or an amount under the least held) is marked too, since
    /// without the block's rows the node can't tell it from one that
    /// waits, and it never says one landed that may wait. Left out when
    /// false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub held_unknown: bool,
    /// Who paid its fee when a sponsor did ([`FeePaidBy`]); null when the
    /// sender's side paid. Left out where the node doesn't know: a row
    /// not in a block yet, a block from a rebuild whose old extra.log
    /// record was lost, a block a release before the fee sponsors' row
    /// kept.
    #[serde(default, deserialize_with = "known", skip_serializing_if = "Option::is_none")]
    pub fee_paid_by: Option<Option<FeePaidBy>>,
    /// For a payment of a BATCH_TRANSFER (P61 "Batch payments", rule
    /// version 18): how many payments that one transaction made. The
    /// batch's rows share its `id`. Left out for a transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_of: Option<u32>,
}

/// Who paid a transaction's fee when a sponsor did (P61 "Fee sponsors:
/// rule version 11"): fee mode 1, from an allowance its sponsor set up, or
/// fee mode 2, a sponsor that signed the transaction.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeePaidBy {
    /// 1 or 2.
    pub mode: u8,
    /// The sponsor's address.
    pub sponsor: String,
    /// The allowance it paid from in mode 1; null in mode 2.
    pub allowance_id: Option<String>,
}

/// A field left out when unknown and `null` when known to be none: a
/// present field, `null` included, reads `Some`.
fn known<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// A held credit's state (P61 "Held transfers from addresses", rule
/// version 11): a transfer from an address to an address that has never
/// signed waits until that address claims it, and returns to the sender
/// after 30 days if it doesn't.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Held {
    /// When it returns to its sender unless claimed, Unix ms.
    pub until: u64,
    pub state: HeldState,
    /// When it was claimed or returned, by its block's time, Unix ms; null
    /// while it waits.
    pub at: Option<u64>,
}

/// Where a held credit is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeldState {
    /// Waiting for its recipient's claim.
    Waiting,
    /// Its recipient claimed it.
    Claimed,
    /// Back at its sender's address, unclaimed.
    Returned,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// A held credit that went back to its sender unclaimed. No transaction
/// returns it, so an account's list carries it beside its transactions
/// ([`TxList::returns`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldReturn {
    /// Always `held_return`.
    pub kind: String,
    /// The transfer that held it.
    pub tx_id: String,
    pub amount: Amount,
    /// The address that didn't claim it.
    pub recipient: String,
    /// When it came back, by its block's time, Unix ms, and that block.
    pub at: u64,
    pub height: u64,
}

/// Sent or received.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    In,
    Out,
}

/// Where a transfer is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferState {
    /// Sent, not in a block yet; also after a reorg removes its block.
    WaitingForBlock,
    /// In a block on the head's chain, not final.
    InBlock,
    Final,
    /// Refused by this node or the network; it never reaches a block.
    Refused,
    /// In a block with a non-zero result: its fee was charged and the
    /// amount didn't move.
    Failed,
    /// Its `expiresAt` passed before any block included it.
    Expired,
    /// Another transaction of the wallet used its nonce in a final block,
    /// so it can never land: nothing was sent, no fee was paid. Terminal.
    Replaced,
}

/// A refusal or a failure: the code, its detail and its words. The body of
/// a 409 from either POST route, and a [`Transfer`]'s `error`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    /// P40's code as `0x` and 4 hex digits, or the node's own
    /// `draft_expired`, `draft_used` or `not_open` ([`NOT_OPEN`]).
    pub code: String,
    pub detail: u32,
    /// The plain sentence from the one table of words.
    pub words: String,
}

/// The node's refusal of a draft or a submission, a chain authorization's
/// or a transfer's, while no release has announced the chain's network
/// (`ChainView.network_id` null): nothing can be signed for a network
/// that has no NETWORK_ID yet, so nothing is kept either.
pub const NOT_OPEN: &str = "not_open";

/// [`NOT_OPEN`]'s words.
pub const NOT_OPEN_WORDS: &str = "Signing for the chain opens when a release announces it. Nothing was signed.";

impl Refusal {
    /// The [`NOT_OPEN`] refusal.
    pub fn not_open() -> Refusal {
        Refusal { code: NOT_OPEN.into(), detail: 0, words: NOT_OPEN_WORDS.into() }
    }
}

/// `GET /api/v1/address/{address}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddressView {
    pub address: String,
    /// The address is this validator's account.
    pub own: bool,
    /// The last time this account sent to it, from the node's own index.
    pub last_sent: Option<u64>,
    /// The address has signed something on the 6529 chain.
    pub signed: bool,
}

/// `POST /api/v1/transfers/draft`'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferDraftRequest {
    pub to: String,
    pub amount: Amount,
    /// The key type the wallet signs with: 1 (an Ethereum wallet), or
    /// from rule version 9 5 (a P-256 key, such as a recovery code) or 6 (a
    /// passkey). Absent: 1.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<u8>,
    /// Who pays the fee (P61 "Fee sponsors: rule version 11"): 3, the
    /// default, the wallet; 1, the allowance `sponsor_ref` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fee_mode: Option<u8>,
    /// Fee mode 1's allowance, `0x` and 64 hex digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_ref: Option<String>,
}

impl TransferDraftRequest {
    /// A transfer of `amount` to `to`, signed with an Ethereum wallet's key
    /// (key type 1), its fee the wallet's (fee mode 3).
    pub fn new(to: String, amount: Amount) -> TransferDraftRequest {
        TransferDraftRequest { to, amount, key_type: None, fee_mode: None, sponsor_ref: None }
    }
}

/// `POST /api/v1/transfers/draft`'s answer: a transfer drafted for the
/// holder's wallet to sign.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TransferDraft {
    pub draft_id: String,
    /// The EIP-712 typed data, from chain-tx's own schema table.
    pub typed_data: serde_json::Value,
    /// The EIP-712 digest the wallet signs: the txId.
    pub tx_id: String,
    pub fee: DraftFee,
    /// After this, submitting the draft gives `draft_expired`.
    pub expires: u64,
    /// The earlier transfer this one takes the place of, so that only one
    /// of the two can land; null for none, and for a resend of the same
    /// transfer (the same recipient and amount). Always present.
    #[serde(deserialize_with = "present")]
    pub replaces: Option<Replaces>,
    /// An earlier transfer with the same recipient and amount that may
    /// still land, on another nonce: if this one is signed too, both can go
    /// through. Null for none. Independent of `replaces`: a draft can carry
    /// both, and the page says this one first. Always present.
    #[serde(deserialize_with = "present")]
    pub duplicate_of: Option<Replaces>,
    /// In fee mode 1, who pays the fee ([`DraftSponsor`]); left out in fee
    /// mode 3, the wallet's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor: Option<DraftSponsor>,
}

/// A fee-mode-1 transfer draft's payer (P61 "Fee sponsors: rule version
/// 11"): the allowance and the sponsor that set it, and whether it pays the
/// fee should the transfer fail; when it doesn't, the wallet does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftSponsor {
    pub allowance_id: String,
    /// The sponsor's address.
    pub sponsor: String,
    pub pays_failure: bool,
}

/// An earlier transfer a draft names, in `replaces` (one this node's pool
/// let go of, on the nonce the new draft takes: it may still land through
/// peers until it expires, and if the new one lands first, it never will)
/// or in `duplicate_of`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Replaces {
    /// Its txId, 0x and 64 hex digits.
    pub tx_id: String,
    /// Its recipient, 0x and 40 hex digits.
    pub to: String,
    pub amount: Amount,
}

/// A draft's fee.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftFee {
    pub estimate: Amount,
    pub most: Amount,
}

/// The body of `POST /api/v1/transfers` and `POST /api/v1/chain/authorization`:
/// a draft and the wallet's signature over it: 65 bytes for an Ethereum
/// wallet; for a transfer drafted with `key_type` 5 or 6, the 64-byte
/// `r || s` and its `proof`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedDraft {
    pub draft_id: String,
    pub signature: String,
    /// The signature's proof, `0x` and hex: a P-256 key's description
    /// (keyType 5, 33 bytes) or a passkey's WebAuthnProof (keyType 6).
    /// Absent for an Ethereum wallet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proof: Option<String>,
}

/// `POST /api/v1/transfers`'s answer: a transfer the node accepted and sent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Submitted {
    pub id: String,
}

/// One local storage offer for this computer's next primary proposal.
/// On a loopback listener, start the node with `VALIDATOR_STORAGE_OFFERS=1`.
/// Use the ordinary write authorization. Send the pair after the current
/// slot's vote deadline and before the next slot's two-second lead time.
/// A queue answer promises neither a block nor a charge.
/// The fee is the signed upper bound in base units, as a decimal string.
/// The four byte strings are 0x-prefixed lower-case hex.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StorageOffer {
    pub slot: u64,
    pub parent_root: String,
    pub tx_id: String,
    pub max_fee: String,
    pub signed_tx: String,
    pub attachment: String,
}

/// A queued pair is not a receipt. It expires with this slot, even if
/// the proposing key is elsewhere or another transaction takes priority.
#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageQueued {
    pub slot: u64,
    pub queued_tx_id: String,
}

/// `GET /api/v1/chain/authorization`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationView {
    pub wallet: String,
    pub state: AuthorizationState,
    /// The authorization's version, or null with none.
    pub auth_version: Option<u64>,
    pub tdh: WalletTdh,
    pub other_wallets: Vec<OtherWallet>,
    pub keys: Vec<ChainKey>,
    /// The first roster day, a first day earning but with no weight for
    /// finality; null until known: once the authorization is in a block,
    /// or before the chain starts for one signed before it. For one
    /// collected for the first roster, the chain's first day.
    pub joins_day: Option<u32>,
    /// The first day with weight for finality; null until known. On the
    /// first roster no account is first-day (CHAIN-SPEC 8.1), so it is the
    /// chain's first day there.
    pub full_weight_day: Option<u32>,
    /// The day the first vested award can be spent; null until known.
    pub first_spendable_day: Option<u32>,
    /// The genesis cut (ms): an authorization signed before it is
    /// collected for the first roster. Null with no cut, when holders join
    /// by AUTH after genesis, and always null with no genesis.
    pub cut_time: Option<u64>,
    /// The AUTH pool item's hash, once the node has one; null before.
    pub id: Option<String>,
    /// The block that included it; null until one does.
    pub height: Option<u64>,
    /// The first day of the account's current run off the roster, as
    /// [`RosterRun::left_day`]; null while on, or not yet on.
    pub left_day: Option<u32>,
    /// Why the chain's genesis left this wallet out of its first roster,
    /// from the genesis files; with `state` none. Null for a wallet it
    /// didn't leave out, or when the node doesn't know.
    pub left_out: Option<LeftOut>,
    /// Today's roster entries of the account whose keys `keys` doesn't list
    /// at all: a key a newer authorization left out, which still holds the
    /// seat until the roster fix after it. Empty when none; null when the
    /// node didn't read today's roster, and from a node before rc.28.
    #[serde(default)]
    pub seated_keys: Option<Vec<SeatedKey>>,
    /// For an account on today's roster whose latest authorization names
    /// a key today's roster doesn't seat (a key change): the first day
    /// whose roster seats every named key. Tomorrow once tomorrow's roster
    /// is fixed and lists them, else the day after the roster fix that
    /// follows the authorization's block (CHAIN-SPEC 8.1). Null when they
    /// are all seated today, when it names none, when the account isn't on
    /// today's roster (`joins_day` and the state say when a new one joins),
    /// when a fix after the authorization left a named key out (a share or
    /// weight too small, a full roster: no day can be promised, though a
    /// later fix may still seat it), or when the node doesn't know;
    /// `named_seat` tells these apart.
    #[serde(default)]
    pub named_from_day: Option<u32>,
    /// Where the roster fix that should seat the named keys stands, for
    /// the same key change, read from the chain's fixed rosters alone:
    /// `pending` until this node has read it (`named_from_day` the day it
    /// should seat them), `fixed` once it has read `named_from_day`'s fixed
    /// roster and it lists every named key, `left_out` when a fix after the
    /// authorization left a named key out (`named_left_out` says which;
    /// `named_from_day` null). Null when it isn't a key change, when the
    /// node doesn't know, and from a node before rc.28.
    #[serde(default)]
    pub named_seat: Option<NamedSeat>,
    /// With `named_seat` `left_out`: the named keys the newest fixed roster
    /// leaves out (tomorrow's once read, else today's). Null otherwise.
    #[serde(default)]
    pub named_left_out: Option<Vec<SeatedKey>>,
    /// Rule version 12 (the identity's validator seat): why the
    /// roster fix leaves this account's cluster seat to another account or
    /// to none, as the chain's own rule reads it (chain-exec's
    /// `consensus::roster::cid_verdict`). Absent when nothing of rule
    /// version 12 holds it back, before rule version 12, and from a node
    /// before it. `not_named` and `none_named` need the identity's records
    /// alone; the other three need the TDH list's cluster, and are absent
    /// where the node reads none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_block: Option<SeatBlock>,
    /// With `seat_block` `joined_since_tdh`: the TDH day from which the
    /// wallet can seat, the first whose list counts its binding; a roster
    /// fix that reads that day's list or a later one can seat it. Absent
    /// otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seat_from_tdh_day: Option<u32>,
}

/// [`AuthorizationView::seat_block`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeatBlock {
    /// The identity has signing rules and names another account for its
    /// validator seat.
    NotNamed,
    /// The identity has signing rules and names no account for its seat.
    NoneNamed,
    /// The cluster's validators belong to two or more identities, one with
    /// signing rules: no seat.
    TwoIdentities,
    /// The wallet joined its identity after the daily TDH snapshot: it
    /// waits a TDH day (`seat_from_tdh_day`).
    JoinedSinceTdh,
    /// The wallet left the identity whose TDH its cluster carries.
    UnboundStale,
    /// The wallet's own key is no longer a full member of its own wallet
    /// rules (removed, or only a helper): no seat until it is again.
    KeyFenced,
    /// The wallet's TDH cluster holds more than 16 wallets: none of them
    /// seats.
    ClusterTooLarge,
    /// The node couldn't read the reason: the seat is unknown, never to be
    /// read as nothing holding the wallet back.
    Unread,
    /// A reason a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// [`AuthorizationView::named_seat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NamedSeat {
    Pending,
    Fixed,
    LeftOut,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// A key as the page names it: its code and its public key. In
/// `seated_keys`, one today's roster seats that the authorization no longer
/// lists; in `named_left_out`, one it names that a roster fix left out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeatedKey {
    pub code: String,
    /// The full 48-byte BLS public key.
    pub pubkey: String,
}

/// A wallet the genesis left out of the first roster, and why.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeftOut {
    pub reason: LeftOutReason,
    /// The TDH day the genesis counted (`tdhDay`), always given.
    pub tdh_day: u32,
}

/// Why the genesis left a wallet out of the first roster (the genesis
/// files' reasons).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeftOutReason {
    /// It held no TDH on `tdh_day`: no weight on the chain.
    ZeroWeight,
    /// It wasn't in `tdh_day`'s wallet list at all: no TDH that day either.
    NoLeaf,
    /// No valid daily grant was in effect at the genesis's cutoff block.
    NoGrant,
    /// The picked grant names no key (a revocation).
    NoKey,
    /// Its grant names a key another identity's grant also names.
    PooledKey,
    /// Another wallet of the same identity is seated.
    Stale,
    /// The identity's latest grants tie, so the daily network honours none.
    Tie,
    /// Two different grants share the latest authVersion.
    Void,
    /// No grant passes the daily network's checks.
    Invalid,
    /// Its identity wasn't on the daily network's final roster for cycle
    /// `tdh_day + 1`: none of its keys cast a valid vote in the 7 cycles
    /// before, or it was excluded (the selection's pass 3, P61 8.1 "The
    /// first roster").
    NotOnDailyRoster,
    /// A reason this build doesn't know: the page shows the join-later
    /// state, never an error.
    #[serde(other)]
    Other,
}

/// Where a wallet's chain authorization is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationState {
    None,
    /// Signed before the genesis cut and collected for the first roster:
    /// on it from the chain's first day.
    Collected,
    /// Kept or sent: before the chain starts the node keeps it and sends it
    /// from the first slots; after, it sends it again every hour until a
    /// block includes it.
    Sent,
    InBlock,
    InRoster,
    LeftRoster,
    /// The holder took the account off the chain: its latest authorization
    /// names no keys (an empty-keys AUTH), with `left_day` the day it took
    /// effect. Unlike a lapse, it doesn't rejoin by itself; the wallet signs
    /// again.
    Left,
    /// Another authorization of the account landed first, so this one can
    /// never apply.
    Superseded,
}

/// A wallet's TDH on the TDH day the chain reads now: its own, and the
/// figure the chain counts for its account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WalletTdh {
    pub day: u32,
    pub date: String,
    /// The wallet's own TDH, a decimal string; null while the node can't
    /// read it (before it has the chain's TDH day lists), never a stand-in
    /// figure. Required: null for unknown, never left out.
    #[serde(deserialize_with = "present")]
    pub wallet_tdh: Option<String>,
    /// The TDH the chain counts for the wallet's account (CHAIN-SPEC 8.1),
    /// a decimal string: the identity's TDH times the wallet's own, over
    /// the sum of the own TDH of every wallet consolidated with it, rounded
    /// down. It can be above or below `wallet_tdh`. The node takes it from
    /// the chain's own weight rule, never from a sum of its own: for an
    /// account on the roster, its ValidatorAuth weight on its weightDay.
    /// Null while the node can't read it; the chain checks the wallet's TDH
    /// itself when it applies an authorization (0x2C16). Required as
    /// `wallet_tdh` is.
    #[serde(deserialize_with = "present")]
    pub counted: Option<String>,
}

/// An optional value that must still be present: `null` for unknown, as
/// the JSON's rules have it, never left out.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    Option::<T>::deserialize(d)
}

/// A wallet consolidated with this one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtherWallet {
    pub wallet: String,
    /// Its own TDH, a decimal string.
    pub wallet_tdh: String,
    /// The TDH the chain counts for its account, as `WalletTdh::counted`.
    pub counted: String,
    pub state: AuthorizationState,
}

/// A key the chain names for a wallet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainKey {
    pub code: String,
    /// The full 48-byte BLS public key; match by it, never by `code`.
    pub pubkey: String,
    /// The computer's name, or null for a key this node doesn't hold.
    pub name: Option<String>,
    /// The key's share of the account's weight, 1 to 10,000, as the
    /// authorization names it.
    pub share: u16,
    pub status: KeyStatus,
    /// Today's roster seats this key for the account: true or false; null
    /// when the node didn't read today's roster, and from a node before
    /// rc.28. A key the latest authorization names can be unseated while
    /// the account is `in_roster`: today's roster, fixed the day before,
    /// still seats the key it named before.
    #[serde(default)]
    pub seated: Option<bool>,
}

/// A key's status on the chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyStatus {
    Named,
    Dropped,
}

/// `GET /api/v1/chain/me`: this computer's chain keys and the wallet the
/// page shows first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMe {
    pub keys: Vec<ChainMeKey>,
    /// The wallet whose chain authorization names this computer's first
    /// key, else the grant's account, else null.
    pub wallet: Option<String>,
}

/// One of this computer's BLS keys, and the wallet whose chain
/// authorization names it, null while none does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainMeKey {
    pub code: String,
    pub pubkey: String,
    pub wallet: Option<String>,
}

/// `POST /api/v1/chain/authorization/draft`'s body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationDraftRequest {
    pub wallet: String,
}

/// `POST /api/v1/chain/authorization/draft`'s answer: a chain
/// authorization drafted for the holder's wallet to sign.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizationDraft {
    pub draft_id: String,
    pub typed_data: serde_json::Value,
    pub auth_version: u64,
    pub keys: Vec<DraftKey>,
    /// After this, submitting the draft gives `draft_expired`.
    pub expires: u64,
}

/// A key an authorization draft names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftKey {
    pub code: String,
    pub pubkey: String,
    pub name: Option<String>,
    /// The key's share of the account's weight, 1 to 10,000.
    pub share: u16,
    /// This computer's key, added by this draft.
    pub new: bool,
}

/// `POST /api/v1/chain/authorization`'s answer: an authorization the node
/// accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationSubmitted {
    pub id: String,
    pub state: AuthorizationState,
}

// ------------------------------------------------- the network awards

/// A vote weight or a sum of them: a decimal string, as [`Amount`] is,
/// though not an amount of currency.
pub type Weight = Amount;

/// `/awards/network/days`' `limit`: its default and most.
pub const NETWORK_DAYS_DEFAULT: u32 = 30;
pub const NETWORK_DAYS_MOST: u32 = 64;
/// `/awards/network/day/{d}`'s `limit`: its default and most.
pub const NETWORK_KEYS_DEFAULT: u32 = 250;
pub const NETWORK_KEYS_MOST: u32 = 1_000;
/// `/awards/network/day/{d}/blocks`' `limit`: its default and most.
pub const NETWORK_BLOCKS_DEFAULT: u32 = 60;
pub const NETWORK_BLOCKS_MOST: u32 = 240;

/// `GET /api/v1/awards/network/days?from&to&limit`: the chain's days,
/// newest first, each with what the settle paid for it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDays {
    /// The chain's first day; null before it starts.
    pub first_day: Option<u32>,
    /// The day of the head's slot.
    pub head_day: u32,
    pub days: Vec<NetworkDayRow>,
    /// The `to` of the next older page; null at the chain's first day.
    pub next_to: Option<u32>,
    pub as_of: AsOf,
}

/// Where a day stands at the head.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DayState {
    /// The head's day.
    Open,
    /// Ended, its settle walk not finished at the head.
    Closing,
    /// Its settle walk finished at the head.
    Settled,
    /// A state a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// How much of something the node holds for a day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    All,
    /// Some: a figure shown is what was recorded, not the day's whole.
    Part,
    None,
    /// A value a later release adds, which this one doesn't know.
    #[serde(other)]
    Unknown,
}

/// What the node holds for a day: the settle units that paid it, and each
/// block's proposer and votes (one record, so those two read alike).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recorded {
    pub awards: Coverage,
    pub blocks: Coverage,
    pub votes: Coverage,
}

/// What settle units paid, summed: as the chain ran them, never
/// recomputed (7.5, 7.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Paid {
    /// The award; its blocks part is the proposer issue and return, its
    /// votes part the voter issue and return, as `/awards/days` gives them.
    pub award: AwardParts,
    pub parts: PaidParts,
    pub released: Amount,
    pub fees: Amount,
    pub forfeited: Amount,
    /// The credit fees the payouts paid.
    pub credit_fees: Amount,
    /// The buckets' unvested amounts after the day.
    pub unvested: Amount,
}

/// An award's four parts: the shares of the proposers' and the voters'
/// halves of the day's issuance (issued) and of the returned forfeits
/// (returned).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidParts {
    pub proposer_issued: Amount,
    pub voter_issued: Amount,
    pub proposer_returned: Amount,
    pub voter_returned: Amount,
}

/// The days a paid figure covers. One day: both are the day. A walk that
/// paid several days at once: `first_day` before `last_day`, the figure
/// shown once, on its last day. `first_day` null: recorded before rc.18,
/// which didn't keep it, so the figure may cover days before `last_day`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaidFor {
    pub first_day: Option<u32>,
    pub last_day: u32,
}

/// Accounts and keys with a paid award above 0 for the day.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Earners {
    pub accounts: u32,
    pub keys: u32,
}

/// The blocks whose settle units paid a day: their lowest and highest
/// height, and whether all of them are final.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleSpan {
    pub first_height: u64,
    pub last_height: u64,
    #[serde(rename = "final")]
    pub final_: bool,
}

/// One day of [`NetworkDays`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDayRow {
    pub day: u32,
    pub date: String,
    /// The symbol the day's amounts are in.
    pub currency: String,
    pub state: DayState,
    /// Every figure is from final blocks, and the day's settle finished.
    #[serde(rename = "final")]
    pub final_: bool,
    /// The day's slots by the rule schedule, empty ones included.
    pub slots: Option<u32>,
    /// Blocks on the read's chain with a slot in the day; null when the
    /// node's index doesn't hold the day whole.
    pub blocks: Option<u32>,
    /// What the settle units whose last day is this day paid; null before
    /// any.
    pub paid: Option<Paid>,
    pub paid_for: Option<PaidFor>,
    /// Later days whose lumped figures cover this day too.
    pub paid_with: Vec<u32>,
    pub earners: Option<Earners>,
    pub settle: Option<SettleSpan>,
    pub recorded: Recorded,
}

/// `GET /api/v1/awards/network/day/{d}?after&limit`: one day, a row per
/// key, ranked.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkDay {
    pub day: u32,
    pub date: String,
    pub currency: String,
    pub state: DayState,
    #[serde(rename = "final")]
    pub final_: bool,
    pub slots: Option<u32>,
    pub blocks: Option<u32>,
    /// The first-included votes for the day's slots, whichever block
    /// carried them; null when none are recorded.
    pub votes: Option<DayVotes>,
    pub paid: Option<Paid>,
    pub paid_for: Option<PaidFor>,
    pub paid_with: Vec<u32>,
    pub earners: Option<Earners>,
    pub settle: Option<SettleSpan>,
    pub recorded: Recorded,
    pub keys: Vec<NetworkKey>,
    /// The rows in all, every page's.
    pub total_keys: u32,
    /// The `after` of the next page; null at the end.
    pub next_after: Option<u32>,
    pub as_of: AsOf,
}

/// A day's votes: `count` those with weight above 0, `zero_weight` those
/// whose target was another chain's (`w` 0), `weight` the sum of `w`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayVotes {
    pub count: u64,
    pub weight: Weight,
    pub zero_weight: u64,
}

/// One key's day, or with `key_id` null an account's own bucket, whose
/// award is always 0 but whose release and fees count in the day's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkKey {
    pub rank: u32,
    pub key_id: Option<String>,
    /// 8 hex digits; null when the node holds no record of the public key.
    pub key_code: Option<String>,
    /// The account paid, or before a payment the key's roster account.
    pub account: String,
    /// Null when the day's blocks and votes aren't recorded.
    pub blocks: Option<u32>,
    pub votes: Option<u32>,
    pub votes_zero_weight: Option<u32>,
    pub vote_weight: Option<Weight>,
    /// Null when nothing paid the key for the day yet, or when the day is
    /// in a later day's lumped figure (the day's `paid_with`).
    pub paid: Option<Paid>,
    pub paid_for: Option<PaidFor>,
}

/// `GET /api/v1/awards/network/day/{d}/blocks?after_slot&limit`: the day's
/// recorded blocks on the read's chain, by slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBlocks {
    pub day: u32,
    pub date: String,
    pub slots: Option<u32>,
    pub blocks: Option<u32>,
    pub recorded: Coverage,
    /// The day's blocks on the read's chain with no record, not listed;
    /// null when `blocks` is.
    pub not_recorded: Option<u32>,
    pub rows: Vec<NetworkBlock>,
    pub next_after_slot: Option<u64>,
    pub as_of: AsOf,
}

/// A block: who proposed it and the votes it first included. No amount:
/// the chain pays per key per day, not per block.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkBlock {
    pub slot: u64,
    pub time: u64,
    pub height: u64,
    pub root: String,
    #[serde(rename = "final")]
    pub final_: bool,
    /// At or below the safe block (`ChainView::safe`): true for every final
    /// block too. False from a node before rc.26.
    #[serde(default)]
    pub safe: bool,
    pub proposer: BlockProposer,
    pub votes: Vec<NetworkVote>,
}

/// A block's proposer, from the block's own record: its code and account
/// are null only for a record a later release writes without them.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockProposer {
    pub key_id: String,
    pub key_code: Option<String>,
    pub account: Option<String>,
    /// The slot's backup made the block, not its proposer (P61 8.2 from
    /// rule version 4): the key and account above are the backup's.
    #[serde(default)]
    pub backup: bool,
}

/// A vote a block first included: for which slot, by which key, of which
/// roster account, with its weight `w`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkVote {
    pub slot: u64,
    pub key_id: String,
    pub key_code: Option<String>,
    pub account: String,
    pub w: Weight,
}

/// Why a chain read or write has no answer: the HTTP status the route
/// sends, with its JSON body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainApiError {
    /// 404: no such transfer, day range or wallet, or the chain isn't
    /// running here. The page shows its own empty state.
    NotFound,
    /// 400: a request the node can't read (an address that isn't 20
    /// bytes, an amount that isn't digits).
    BadRequest(String),
    /// 409: the node refused a draft or a submission, with its code,
    /// detail and words.
    Refused(Refusal),
    /// 503: the chain engine didn't answer a write within 2 s, or is
    /// stopping. The page says so and lets the holder try again.
    Unavailable,
}

/// The local API's identity routes (`/api/v1/chain/id/{route}`): the GET
/// routes of API mode (the gateway's API, GATEWAY-API.md) a holder's
/// identity screen, its pTDH screens (grants by grantor and grantee, one
/// grant, a holder's summary, a voter's credit) and `validator identity`
/// read, by their first part, and the two POSTs. `providers` is the AI
/// row's (P61 1.17): a provider's record with its serving keys, and a key's
/// owner, which the provider screens check a change against before a
/// wallet signs it; and `anchor`, the ended epoch and RANDAO mix a signed
/// key list names. The rest of API mode (the feed, proofs, raw records, the
/// saved days' wallet lists, TDH lists) stays off the local API. From rule
/// version 9 an account's signing rules (`policy/{account}`,
/// `policy/by-member/{address}`) and a shared account (`shared/{account}`);
/// from rule version 10 a proposal (`proposal/{id}`) and a shared
/// account's proposals (`shared/{account}/proposals`).
/// Escrow's screens read an escrow (`escrows`) and, for a prize, its
/// decision (`decisions`); Send and Claim read what waits for an address
/// (`held`); the fee sponsors' screens read a wallet's sponsorships
/// (`sponsors`). `assets`, an asset's record and a wallet's assets, for
/// the asset screens; and the 6529 NFT's `works`, `holdings`, `units`,
/// `collections` and `receipts`, for its screens; and the market's `orders`
/// and `fills` (a bid's outcome), for the market screens.
/// `models` is the model list's (6529 AI's part A): an entry by its ID,
/// which the listing screens check a listing or a withdrawal against.
pub const ID_ROUTES: &[&str] = &[
    "identities",
    "levels",
    "handles",
    "membership",
    "delegations",
    "ratings",
    "ptdh",
    "ops",
    "tx",
    "status",
    "providers",
    "models",
    "anchor",
    "escrows",
    "decisions",
    "held",
    "sponsors",
    "works",
    "holdings",
    "units",
    "collections",
    "receipts",
    "orders",
    "fills",
    "policy",
    "shared",
    "proposal",
    "assets",
];

/// The POSTs of [`ID_ROUTES`]: an operation's draft and its submit, and
/// `describe`, a co-signer's read of a signing request: what the node
/// makes of a transaction's unsigned bytes and the signatures so far.
pub const ID_POSTS: &[&str] = &["draft", "submit", "describe"];

/// Submit's words (a 503 `unavailable`) when the node's pool can't take a
/// transaction now: said before the pool takes it, so sending it again
/// can't send it twice. API mode's submit says them, and the local API's
/// scheduler of held transactions reads them to try again.
pub const POOL_BUSY: &str = "the node's pool is busy; try again";

/// Whether `GET /api/v1/chain/id/{route}` is one the local API answers:
/// [`ID_ROUTES`] by its first part; of `membership`, the import's state
/// and one wallet's membership (`membership/wallets/{address}`: its
/// identity, or when it left one), never the wallet and day lists; one
/// 6529 wallet's rules (`wallets/{address}`, rule version 9: its policy,
/// lock, daily limit and waiting changes, from this node's state), and
/// the session keys and grants and the validators of the identity it is
/// in (`wallets/{address}/keys` and `wallets/{address}/validators`, and the
/// days its validator keys signed and missed,
/// `wallets/{address}/validators/days`; `identities/{id}/keys`,
/// `identities/{id}/validators`, `identities/{id}/validators/days` and the
/// groups it is a member of, `identities/{id}/groups`, by their first
/// part);
/// its contract wallet approvals on record, all or one by its changeId
/// (`wallets/{address}/approvals[/{changeId}]`), and the gate they are read
/// under (`approvals`), rule version 18;
/// `handle-rules`, rule version 8's handle limits with no identity;
/// `channel-rules`, rule version 15's paid channels' deposits and
/// lifetimes, for the screen that opens a channel; the
/// chain's list of validators for a day (`validators/days/{day}`), nothing
/// else under `validators`; and of
/// `waves` and `decisions`, what lending TDH for one wave or decision
/// checks (node-ui ptdh.js): one wave or decision by its ID, number or
/// legacy link, the waves import's state and the wave REP an identity
/// gives (`waves/rep/by-rater/{id}`, an identity's ID only). Of their
/// lists, only the decisions whose result is due (`decisions/due`, each
/// with its SETTLEMENT_REQUEST's figures): the Waves screen's results
/// ready list (node-ui settle.js). An identity's TDH on a day and on the
/// day before (`identities/{id}/tdh`) is open by its first part too; the
/// TDH lists themselves stay off. An identity's transactions
/// (`identities/{id}/txs`) are open by their first part, and one
/// account's (`accounts/{account}/txs`, a wallet's address or an
/// identity's ID), for the history on an identity's page and a wallet's;
/// nothing else under `accounts`.
pub fn id_route_open(route: &str) -> bool {
    let parts: Vec<&str> = route.split('/').collect();
    if parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    fn id(s: &str) -> bool {
        s.len() == 66 && s.starts_with("0x") && s.bytes().skip(2).all(|b| b.is_ascii_hexdigit())
    }
    match parts.as_slice() {
        ["membership"] | ["membership", "wallets", _] => true,
        ["membership", ..] => false,
        ["wallets", _] | ["wallets", _, "keys" | "validators"] | ["wallets", _, "validators", "days"] => true,
        ["wallets", _, "approvals"] | ["wallets", _, "approvals", _] => true,
        ["wallets", ..] => false,
        ["accounts", _, "txs"] => true,
        ["accounts", ..] => false,
        ["champions"] => true,
        ["level", p] => id(p),
        ["handle-rules"] => true,
        ["handle-rules", ..] => false,
        ["approvals"] => true,
        ["approvals", ..] => false,
        ["channel-rules"] => true,
        ["channel-rules", ..] => false,
        ["validators", "days", _] => true,
        ["validators", ..] => false,
        ["decisions", "due"] => true,
        ["waves", "import"] => true,
        ["waves", "rep", "by-rater", rater] => id(rater),
        ["waves" | "decisions", "by-number" | "by-legacy", _] => true,
        ["waves" | "decisions", one] => id(one),
        ["waves" | "decisions", ..] => false,
        [first, ..] => ID_ROUTES.contains(first),
        [] => false,
    }
}

/// Whether `method` on `route` (the path after `/api/v1/chain/id/`) is one
/// of the document routes, the node's own store ([`crate::docs`]) beside
/// the identity routes: `POST docs/statement` and `POST docs/profile`
/// store a document, `GET docs/{id}` reads one and `DELETE docs/{id}`
/// erases one, `{id}` a statement's commitment or a profile document's
/// CID. The node serves only what its own holder stored here; it fetches
/// none from other nodes.
pub fn docs_route_open(method: &str, route: &str) -> bool {
    match (method, route.split('/').collect::<Vec<_>>().as_slice()) {
        ("POST", ["docs", "statement" | "profile"]) => true,
        ("GET" | "HEAD" | "DELETE", ["docs", id]) => !id.is_empty() && !matches!(*id, "statement" | "profile"),
        _ => false,
    }
}

/// Whether `method` on `route` (the path after `/api/v1/chain/id/`) is
/// the picture route, `GET media/{cid}`: a picture or banner image this
/// node fetched for an identity's document and checked against its CID
/// (`0x` hex), read with the read rule so the page's `<img>` can show
/// it. It serves only what the node holds; a read never fetches.
pub fn media_route_open(method: &str, route: &str) -> bool {
    let parts: Vec<&str> = route.split('/').collect();
    matches!((method, parts.as_slice()), ("GET" | "HEAD", ["media", id]) if !id.is_empty())
}

/// The picture route's answer: the picture's bytes and media type, or
/// API mode's refusal shape in JSON.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MediaAnswer {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl MediaAnswer {
    /// API mode's refusal shape, as [`IdAnswer::error`].
    pub fn error(status: u16, code: &str, message: &str) -> MediaAnswer {
        let a = IdAnswer::error(status, code, message);
        MediaAnswer { status: a.status, content_type: "application/json", body: a.body }
    }
}

/// An identity route's answer: API mode's status and JSON body, unchanged.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdAnswer {
    pub status: u16,
    pub body: Vec<u8>,
}

impl IdAnswer {
    /// API mode's refusal shape, `{ "error": { "code", "message" } }`.
    pub fn error(status: u16, code: &str, message: &str) -> IdAnswer {
        let body = serde_json::to_vec(&serde_json::json!({ "error": { "code": code, "message": message } }))
            .unwrap_or_default();
        IdAnswer { status, body }
    }
}

// ------------------------------------------------- the chain's roster

/// `GET /api/v1/chain/roster`: the validators on the chain's roster for
/// today's UTC day where the head's state holds its record (fixed the day
/// before), else the head's day; its `Roster[day]` record and the list it
/// commits (CHAIN-SPEC 8.1), as the head's state and the store hold them. From
/// rule version 5 consensus, the day's attestations and the awards all
/// read this roster, so the Network page counts and lists the network's
/// validators from it (rc.26), never from the daily roster, which holds
/// only the accounts whose grant this computer could check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRoster {
    /// The roster's UTC day: the wall clock's where the head's state
    /// already holds its record, else the head's.
    pub day: u32,
    pub date: String,
    /// What the chain is doing on this computer, as `GET /chain` says it.
    /// A page takes the roster as the network's today only with `day`
    /// today and the list whole: a chain catching up holds an older day's,
    /// and the page says so.
    pub state: ChainState,
    /// The head's state holds the day's Roster record. False before the
    /// day's roster is fixed: the counts are 0 and `keys` empty.
    pub held: bool,
    /// The record's accounts and keys (one key, one validator), and W, the
    /// weight they hold together.
    pub accounts: u32,
    pub validators: u32,
    pub w: Weight,
    /// Of the list's keys, those whose account is active at the fix (8.1's
    /// X): only their votes count for finality and the day's agreement.
    pub active: u32,
    /// The accounts of those keys.
    pub active_accounts: u32,
    /// The list's keys, heaviest first, then by keyId. Empty when the store
    /// no longer holds the day's list.
    pub keys: Vec<ChainRosterKey>,
    pub as_of: AsOf,
}

/// One key on the chain's roster ([`ChainRoster::keys`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainRosterKey {
    pub key_id: String,
    /// The 8-hex key code: the last 4 bytes of its public key.
    pub key_code: String,
    /// Its account: an address account's address, else its 32-byte ID.
    pub account: String,
    /// Its part of [`ChainRoster::w`].
    pub weight: Weight,
    /// Its account is active at the fix (8.1's X).
    pub active: bool,
    /// The day is its account's first on the roster (8.1's F).
    pub first: bool,
}

/// One to four distinct native state keys, in the caller's order.
/// The local client and server use the same bounds before asking the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizedKeys(Vec<String>);

impl FinalizedKeys {
    pub const MAX: usize = 4;

    /// A state key has 2 to 128 bytes. Normalize hex digits before checking
    /// for duplicates or sending a key in a query.
    pub fn parse<'a>(keys: impl IntoIterator<Item = &'a str>) -> Option<Self> {
        let mut out = Vec::new();
        for key in keys {
            let digits = key.strip_prefix("0x")?;
            if out.len() == Self::MAX
                || !(4..=256).contains(&digits.len())
                || !digits.len().is_multiple_of(2)
                || !digits.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return None;
            }
            let key = key.to_ascii_lowercase();
            if out.contains(&key) {
                return None;
            }
            out.push(key);
        }
        (!out.is_empty()).then_some(Self(out))
    }

    pub fn keys(&self) -> &[String] {
        &self.0
    }
}

/// A StateProof v1 for exactly this key. A proof of absence has
/// `member = false`. A missing proof makes the entire read unavailable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FinalizedProof {
    pub key: String,
    pub member: bool,
    pub state_proof: String,
}

/// The same checkpoint bytes as the record-only read, with all requested
/// proofs at its block root and in request order.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FinalizedBundle {
    pub record: String,
    pub proofs: Vec<FinalizedProof>,
}

/// One ascending page of CE blocks. Heights above the record are tentative.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBlocks {
    pub record: String,
    pub tip_height: u64,
    pub tip_root: String,
    pub blocks: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceRange {
    from: u64,
    limit: u64,
}

impl EvidenceRange {
    pub fn parse(from: &str, limit: &str) -> Option<Self> {
        let number = |s: &str| {
            if s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            s.parse::<u64>().ok()
        };
        let (from, limit) = (number(from)?, number(limit)?);
        if from == 0 || !(1..=16).contains(&limit) {
            return None;
        }
        from.checked_add(limit - 1)?;
        Some(Self { from, limit })
    }

    pub fn bounds(self) -> (u64, u64) {
        (self.from, self.limit)
    }
}

/// What the local API's chain routes call. The chain engine implements it
/// over the snapshot it rebuilds after each pass. The fake node implements
/// it for the page's own tests. Writes and reads that need the engine's
/// store go to its command queue and answer within 2 s, or
/// give [`ChainApiError::Unavailable`].
pub trait ChainApi: Send + Sync {
    /// `GET /api/v1/chain`.
    fn chain(&self) -> ChainView;
    /// `GET /api/v1/chain/finalized-record`: a local checkpoint as
    /// 0x-prefixed hex. Available only on an opted-in loopback listener
    /// with the same authorization as a private document read.
    fn finalized_record(&self) -> Result<String, ChainApiError> {
        Err(ChainApiError::NotFound)
    }
    /// Selected signed blocks on the same opt-in loopback reader.
    fn evidence_blocks(&self, _range: EvidenceRange) -> Result<EvidenceBlocks, ChainApiError> {
        Err(ChainApiError::NotFound)
    }
    /// Open one selected block by height and root. The same private
    /// loopback reader serves both this and the signed block pages.
    fn evidence_state(&self, _at: &EvidenceAt) -> Result<EvidenceState, EvidenceError> {
        Err(EvidenceError::Disabled)
    }
    /// The same opt-in local read with one `key` parameter per state key.
    fn finalized_proofs(&self, _keys: &FinalizedKeys) -> Result<FinalizedBundle, ChainApiError> {
        Err(ChainApiError::NotFound)
    }
    /// `GET /api/v1/awards`.
    fn awards(&self) -> Result<AwardsView, ChainApiError>;
    /// `GET /api/v1/awards/days?from&to`: at most 64 days, newest first.
    /// Without either bound, the last 30 settled days. With one bound, the
    /// newest days on that side of it, at most 64. The route has checked
    /// `from <= to` and the 64-day span when both are given.
    fn award_days(&self, from: Option<u32>, to: Option<u32>) -> Result<AwardDays, ChainApiError>;
    /// `GET /api/v1/awards/network/days?from&to&limit`: at most `limit`
    /// days, newest first, from `to` (or the head's day) back to `from` (or
    /// the chain's first day). The route has checked `from <= to` and
    /// `limit` from 1 to 64.
    fn network_days(&self, from: Option<u32>, to: Option<u32>, limit: u32) -> Result<NetworkDays, ChainApiError>;
    /// `GET /api/v1/awards/network/day/{d}?after&limit`: day `day`'s rows
    /// ranked after `after` (0 for the first page), at most `limit`, which
    /// the route has checked is from 1 to 1,000. 404 for a day before the
    /// chain's first or after the head's.
    fn network_day(&self, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError>;
    /// `GET /api/v1/awards/network/day/{d}/blocks?after_slot&limit&proposer`:
    /// the day's blocks with a slot after `after_slot`, at most `limit`,
    /// which the route has checked is from 1 to 240; with `proposer` (an
    /// account, `0x` and 40 or 64 lowercase hex digits), only the blocks
    /// it proposed, the day's figures unchanged. 404 as `network_day`.
    fn network_blocks(
        &self,
        day: u32,
        after_slot: Option<u64>,
        limit: u32,
        proposer: Option<&str>,
    ) -> Result<NetworkBlocks, ChainApiError>;
    /// `GET /api/v1/transfers?before&limit`: at most `limit` rows, and up to
    /// 31 more where the page would otherwise split a batch payment's rows.
    fn transfers(&self, before: Option<&str>, limit: usize) -> Result<TransferList, ChainApiError>;
    /// `GET /api/v1/transfers/{id}`: 404 for a transfer neither the chain
    /// nor this computer's sent ones hold; 503 while the sent ones aren't
    /// read back yet (after a restart, until the pool answers).
    fn transfer(&self, id: &str) -> Result<Transfer, ChainApiError>;
    /// `GET /api/v1/address/{address}`.
    fn address(&self, address: &str) -> Result<AddressView, ChainApiError>;
    /// `POST /api/v1/transfers/draft`.
    fn draft_transfer(&self, request: TransferDraftRequest) -> Result<TransferDraft, ChainApiError>;
    /// `POST /api/v1/transfers`.
    fn submit_transfer(&self, signed: SignedDraft) -> Result<Submitted, ChainApiError>;
    /// `POST /api/v1/chain/storage-offer` on an opted-in local node only.
    fn offer_storage(&self, _offer: StorageOffer) -> Result<StorageQueued, ChainApiError> {
        Err(ChainApiError::NotFound)
    }
    /// `GET /api/v1/chain/me`.
    fn me(&self) -> Result<ChainMe, ChainApiError>;
    /// `GET /api/v1/chain/authorization?wallet`.
    fn authorization(&self, wallet: &str) -> Result<AuthorizationView, ChainApiError>;
    /// `POST /api/v1/chain/authorization/draft`.
    fn draft_authorization(&self, request: AuthorizationDraftRequest) -> Result<AuthorizationDraft, ChainApiError>;
    /// `POST /api/v1/chain/authorization`.
    fn submit_authorization(&self, signed: SignedDraft) -> Result<AuthorizationSubmitted, ChainApiError>;
    /// `GET /api/v1/chain/find?q=TEXT`: `q` trimmed, at most
    /// [`FIND_TEXT_MOST`] characters, which the route has checked.
    fn find(&self, q: &str) -> Result<Find, ChainApiError>;
    /// `GET /api/v1/chain/block/{height|root}`: 404 above the head, and for
    /// a root the store doesn't hold.
    fn block(&self, id: &BlockId) -> Result<ChainBlock, ChainApiError>;
    /// `GET /api/v1/chain/tx/{id}`: `id` is `0x` and 64 lowercase hex
    /// digits. 404 for a transaction neither on the chain, nor held by a
    /// block off the chain, nor sent by this computer; 503 while what this
    /// computer sent isn't read back yet (after a restart, until the pool
    /// answers).
    fn tx(&self, id: &str) -> Result<TxView, ChainApiError>;
    /// `GET /api/v1/chain/account/{account}`: `account` is `0x` and 40 or
    /// 64 lowercase hex digits. Any address is an account; 404 for an
    /// identity neither the head's state nor the index names.
    fn account(&self, account: &str) -> Result<ChainAccount, ChainApiError>;
    /// `GET /api/v1/chain/account/{account}/transfers?before&limit`: the
    /// account's transfers on the read's chain, newest first, as
    /// `GET /transfers` lists this computer's; `limit` from 1 to 100. Any
    /// well-formed account gets a list, empty with none.
    fn account_transfers(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TransferList, ChainApiError>;
    /// `GET /api/v1/chain/account/{account}/txs?before&limit`: every
    /// transaction of the account on the read's chain, newest first, its
    /// transfers and the rest together ([`TxList`]); `limit` from 1 to 100,
    /// `before` a transaction's ID, as `account_transfers` takes them. Any
    /// well-formed account gets a list, empty with none. 404 from a node
    /// that doesn't answer it, which the pages read as one before it.
    fn account_txs(&self, account: &str, before: Option<&str>, limit: usize) -> Result<TxList, ChainApiError> {
        let _ = (account, before, limit);
        Err(ChainApiError::NotFound)
    }

    /// `GET /api/v1/chain/days`: the TDH days the chain agrees on by
    /// attestation ([`days`]). 404 from a node that doesn't answer it, which
    /// the pages read as before that rule version.
    fn chain_days(&self) -> Result<ChainDays, ChainApiError> {
        Err(ChainApiError::NotFound)
    }

    /// `GET /api/v1/chain/id/{route}` (`method` `GET`, `query` the
    /// request's pairs) and `POST /api/v1/chain/id/draft|submit` (`body`
    /// the JSON): API mode's route `/v1/{route}` over this node's own
    /// state, its status and body unchanged. The route has checked `route`
    /// against [`id_route_open`] or [`ID_POSTS`]. A chain without them (the
    /// fake node, a node whose chain doesn't run) answers 404.
    fn identity_route(&self, method: &str, route: &str, query: &[(String, String)], body: &[u8]) -> IdAnswer {
        let _ = (method, route, query, body);
        IdAnswer::error(404, "not_found", "the 6529 chain's identities aren't read on this computer")
    }

    /// `POST /api/v1/chain/eth/prove` (`body` the JSON, an
    /// [`EthProveRequest`]): the drafts that put an Ethereum fact on the
    /// chain ([`eth_prove`]), as API mode's `POST /v1/eth/prove` answers
    /// them: 200 and an [`EthProve`], or its refusal shape. A node without
    /// an Ethereum source or chain state answers 503 `source_unavailable`.
    fn eth_prove(&self, body: &[u8]) -> IdAnswer {
        let _ = body;
        IdAnswer::error(503, "source_unavailable", "this computer reads no Ethereum proofs")
    }

    /// The document routes ([`docs_route_open`]): `method` and `route` as
    /// the local API took them (`HEAD` as `GET`), `body` a write's JSON.
    /// The answer is `{ "data": ... }` or API mode's refusal shape. The
    /// route has checked the caller's right: a read's, or for a write or a
    /// delete the page's session or the admin token. A chain without the
    /// node's document store (the fake node, a node whose chain doesn't
    /// run) answers 404.
    fn docs_route(&self, method: &str, route: &str, body: &[u8]) -> IdAnswer {
        let _ = (method, route, body);
        IdAnswer::error(404, "not_found", "this computer keeps no documents")
    }

    /// `GET docs/{id}` with the read's query: `principal`, the identity
    /// whose profile document the chain names as `{id}`, lets a node with
    /// IPFS content ([`crate::content`]) fetch and check it, and answer
    /// with the pictures it names. Without that, as [`ChainApi::docs_route`].
    fn docs_read(&self, route: &str, query: &[(String, String)]) -> IdAnswer {
        let _ = query;
        self.docs_route("GET", route, &[])
    }

    /// `GET media/{id}` ([`media_route_open`]): a picture this node holds,
    /// checked again as it is read. 404 from a node without IPFS content.
    fn media(&self, id: &str) -> MediaAnswer {
        let _ = id;
        MediaAnswer::error(404, "not_found", "This computer doesn't keep that picture.")
    }

    /// `GET /api/v1/chain/roster`: the chain's roster for today, or the
    /// head's day while the head holds no record of today ([`ChainRoster`]). 404 from a node that doesn't answer it, which
    /// the Network page reads as its own list only, said as such.
    fn roster(&self) -> Result<ChainRoster, ChainApiError> {
        Err(ChainApiError::NotFound)
    }
}

#[test]
fn finalized_keys_are_bounded_distinct_and_ordered() {
    let max = format!("0x{}", "ab".repeat(128));
    let keys = FinalizedKeys::parse(["0xFFFF", "0x0000", &max, "0xabCD"]).unwrap();
    assert_eq!(keys.keys(), &["0xffff", "0x0000", &max, "0xabcd"]);
    assert!(FinalizedKeys::parse([]).is_none());
    assert!(FinalizedKeys::parse(["0xeeee", "0xeeEE"]).is_none());
    assert!(FinalizedKeys::parse(["0x0102", "0x0103", "0x0104", "0x0105", "0x0106"]).is_none());
    for bad in ["", "0x", "0x00", "0x0f123", "0x01xz", "aabb", "0x00&1", &format!("{max}ab")] {
        assert!(FinalizedKeys::parse([bad]).is_none());
    }
}

#[cfg(test)]
mod own_turn_tests {
    use super::*;

    /// The JSON of an own turn, its field and outcome names; an outcome a
    /// later release adds reads as unknown, so an older reader still reads
    /// the rest.
    #[test]
    fn an_own_turn_reads_and_writes_by_these_names() {
        let t = OwnTurn {
            slot: 9600,
            epoch: 1200,
            key: Some("a1a1a1a1".into()),
            outcome: TurnOutcome::SecondComputer,
            block: Some("06060606".into()),
            why: Some("the chain has block 06060606 by this key".into()),
            reason: None,
            at: None,
        };
        assert_eq!(
            serde_json::to_value(&t).unwrap(),
            serde_json::json!({
                "slot": 9600, "epoch": 1200, "key": "a1a1a1a1", "outcome": "second_computer",
                "block": "06060606", "why": "the chain has block 06060606 by this key"
            }),
            "no reason and no time: the JSON a node before 0.31.1 wrote"
        );
        for (o, name) in [
            (TurnOutcome::ToCome, "to_come"),
            (TurnOutcome::Checking, "checking"),
            (TurnOutcome::Made, "made"),
            (TurnOutcome::Missed, "missed"),
            (TurnOutcome::NotCounted, "not_counted"),
        ] {
            assert_eq!(serde_json::to_value(o).unwrap(), serde_json::json!(name));
        }
        let later: OwnTurn = serde_json::from_value(serde_json::json!({
            "slot": 1, "epoch": 0, "key": null, "outcome": "an_outcome_of_rc_30", "block": null, "why": null
        }))
        .unwrap();
        assert_eq!(later.outcome, TurnOutcome::Unknown);
    }

    /// A turn's reason and time, and the day's turns: by these names, the
    /// times of a turn too late beside its code; a code a later release
    /// adds reads as unknown, and a node before 0.31.1, which leaves them
    /// out, reads as none.
    #[test]
    fn a_turns_reason_and_the_days_turns_read_and_write_by_these_names() {
        let t = OwnTurn {
            slot: 9600,
            epoch: 1200,
            key: Some("a1a1a1a1".into()),
            outcome: TurnOutcome::Missed,
            block: None,
            why: Some("no block, it was too late to send by the slot's send time".into()),
            reason: Some(TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 }),
            at: Some(1_764_460_800_000),
        };
        let json = serde_json::json!({
            "slot": 9600, "epoch": 1200, "key": "a1a1a1a1", "outcome": "missed", "block": null,
            "why": "no block, it was too late to send by the slot's send time",
            "reason": {"code": "busy_before", "took_ms": 641, "end_ms": 645, "send_ms": 500},
            "at": 1_764_460_800_000_u64
        });
        assert_eq!(serde_json::to_value(&t).unwrap(), json);
        assert_eq!(serde_json::from_value::<OwnTurn>(json).unwrap(), t);
        for (w, code) in [
            (TurnWhy::StartedLate { at_ms: 812, send_ms: 500 }, "started_late"),
            (TurnWhy::SlowBuild { took_ms: 700, end_ms: 740, send_ms: 500 }, "slow_build"),
            (TurnWhy::Late, "late"),
            (TurnWhy::ChainMovedOn, "chain_moved_on"),
            (TurnWhy::NotKept, "not_kept"),
            (TurnWhy::OtherBlock, "other_block"),
            (TurnWhy::BackupTaken, "backup_taken"),
            (TurnWhy::FellBehind, "fell_behind"),
            (TurnWhy::DidNotRun, "did_not_run"),
            (TurnWhy::KeyWaiting, "key_waiting"),
            (TurnWhy::KeyRefused, "key_refused"),
            (TurnWhy::BuildFailed, "build_failed"),
            (TurnWhy::OldChain, "old_chain"),
            (TurnWhy::NoReason, "no_reason"),
            (TurnWhy::ClockOff, "clock_off"),
            (TurnWhy::CatchingUp, "catching_up"),
            (TurnWhy::ListsWait, "lists_wait"),
            (TurnWhy::OtherKey, "other_key"),
            (TurnWhy::BeforeStart, "before_start"),
            (TurnWhy::CheckedLate, "checked_late"),
            (TurnWhy::SecondComputer, "second_computer"),
        ] {
            let v = serde_json::to_value(w).unwrap();
            assert_eq!(v["code"], code, "{w:?}");
            assert_eq!(serde_json::from_value::<TurnWhy>(v).unwrap(), w);
        }
        let later: TurnWhy = serde_json::from_value(serde_json::json!({"code": "a_reason_of_0_31", "ms": 5})).unwrap();
        assert_eq!(later, TurnWhy::Unknown);
        let old: OwnTurn = serde_json::from_value(serde_json::json!({
            "slot": 1, "epoch": 0, "key": null, "outcome": "missed", "block": null, "why": "no block"
        }))
        .unwrap();
        assert_eq!((old.reason, old.at), (None, None));
        let day = OwnTurnsDay {
            since: 1_764_374_400_000,
            since_start: false,
            turns: 40,
            missed: 3,
            reasons: vec![
                TurnCount { reason: TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 }, count: 2 },
                TurnCount { reason: TurnWhy::NotKept, count: 1 },
            ],
        };
        let json = serde_json::json!({
            "since": 1_764_374_400_000_u64, "since_start": false, "turns": 40, "missed": 3,
            "reasons": [
                {"reason": {"code": "busy_before", "took_ms": 641, "end_ms": 645, "send_ms": 500}, "count": 2},
                {"reason": {"code": "not_kept"}, "count": 1}
            ]
        });
        assert_eq!(serde_json::to_value(&day).unwrap(), json);
        assert_eq!(serde_json::from_value::<OwnTurnsDay>(json).unwrap(), day);
        // Which reasons count as missed, and which are too late.
        assert!(TurnWhy::BusyBefore { took_ms: 1, end_ms: 2, send_ms: 1 }.missed() && TurnWhy::DidNotRun.missed());
        assert!(!TurnWhy::ClockOff.missed() && !TurnWhy::ListsWait.missed() && !TurnWhy::Unknown.missed());
        assert!(TurnWhy::Late.late() && !TurnWhy::ChainMovedOn.late());
        assert_eq!(
            TurnWhy::SlowBuild { took_ms: 1, end_ms: 501, send_ms: 500 }.kind(),
            TurnWhy::SlowBuild { took_ms: 900, end_ms: 950, send_ms: 500 }.kind()
        );
    }
}

#[cfg(test)]
mod id_route_tests {
    use super::*;

    /// The local API opens API mode's reads a holder's identity screen and
    /// `validator identity` need, and none of the rest.
    #[test]
    fn only_the_identity_reads_are_open() {
        for r in [
            "identities/by-wallet/0x5eed000000000000000000000000000000000001",
            "identities/by-handle/sample_holder",
            "identities/0x01",
            "levels/0x01",
            "handles/sample_holder",
            "membership",
            "membership/wallets/0x5eed000000000000000000000000000000000001",
            "wallets/0x5eed000000000000000000000000000000000001",
            "wallets/0x5eed000000000000000000000000000000000001/keys",
            "identities/0x01/tdh",
            "identities/0x01/keys",
            "wallets/0x5eed000000000000000000000000000000000001/validators",
            "identities/0x01/validators",
            "identities/0x01/groups",
            "wallets/0x5eed000000000000000000000000000000000001/approvals",
            "wallets/0x5eed000000000000000000000000000000000001/approvals/0x01",
            "approvals",
            "handle-rules",
            "channel-rules",
            "delegations/of-wallet/0x01",
            "ratings/totals/0x01",
            "ptdh/grants/by-grantor/0x01",
            "ptdh/grants/by-grantee/0x5eed000000000000000000000000000000000001",
            "ptdh/holders/0x01",
            "ptdh/credit/0x01/0x02",
            "ops",
            "tx/0x01",
            "status",
            "providers/0x5eed000000000000000000000000000000000001",
            "providers/keys/0x01",
            "models/0x01",
            "anchor",
            "assets/0x01",
            "assets/by-wallet/0x5eed000000000000000000000000000000000001",
            "works/0x01",
            "works/by-identity/0x01",
            "collections/0x01",
            "receipts/by-recipient/0x5eed000000000000000000000000000000000001",
            "receipts/0x01",
            "policy/0x01",
            "policy/by-member/0x5eed000000000000000000000000000000000001",
            "shared/0x01",
            "shared/0x01/proposals",
            "proposal/0x01",
            // the chain's list of validators for a day
            "validators/days/20800",
            // what lending TDH for one wave or decision checks
            "waves/import",
            "waves/by-number/12",
            "waves/by-legacy/1f0c6a52-6b1f-4c2e-9d3a-0a1b2c3d4e5f",
            "waves/0x0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b",
            "waves/rep/by-rater/0xb7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2",
            "decisions/by-number/40",
            "decisions/by-legacy/1f0c6a52-6b1f-4c2e-9d3a-0a1b2c3d4e5f",
            "decisions/0x0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e",
            "escrows/0x01",
            "held/0x01",
            "sponsors/by-sponsor/0x01",
            "champions",
            "level/0xabababababababababababababababababababababababababababababababab",
            // an identity's transactions, and an account's
            "identities/0x01/txs",
            "accounts/0x5eed000000000000000000000000000000000001/txs",
            "accounts/0x01/txs",
            // the days an identity's validator keys signed and missed
            "identities/0x01/validators/days",
            "wallets/0x5eed000000000000000000000000000000000001/validators/days",
        ] {
            assert!(id_route_open(r), "{r}");
        }
        for r in [
            "",
            "feed",
            "champions/0",
            "level",
            "level/0x01",
            "level/0xabababababababababababababababababababababababababababababababab/more",
            "feed/families",
            "proof/0x01",
            "state/0x01",
            "tdh",
            "tdh/wallets/0x01",
            "membership/wallets",
            "membership/wallets/0x01/x",
            "wallets",
            "wallets/0x01/x",
            "wallets/0x01/keys/x",
            "wallets/0x01/validators/x",
            "wallets/0x01/approvals/0x01/x",
            "approvals/x",
            "wallets/0x01/validators/days/x",
            "wallets/0x01/days",
            "membership/days/3",
            "membership/days/3/wallets",
            "handle-rules/x",
            "channel-rules/x",
            "validators",
            "validators/days",
            "validators/days/20800/x",
            "validators/0x01",
            "identities//x",
            "identities/",
            "draft",
            "submit",
            "describe",
            "policy/",
            // the wave and decision lists, and all but one by its ID
            "waves",
            "waves/0x01",
            "waves/0x0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b/decisions",
            "waves/0x0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b0a1b/rep/ratings",
            "waves/by-number/12/x",
            // a rater is an identity's ID: never a short word, a wallet or a handle
            "waves/rep/by-rater/0x01",
            "waves/rep/by-rater/0x5eed000000000000000000000000000000000001",
            "waves/rep/by-rater/sample_holder",
            "waves/rep/by-rater/0xb7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2b7e2/x",
            "decisions",
            "decisions/upcoming",
            "decisions/0x0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e0d2e/policies",
            "groups/0x01",
            "entries/by-number/3",
            // nothing under accounts but one account's transactions
            "accounts",
            "accounts/0x01",
            "accounts/0x01/txs/x",
            "accounts//txs",
        ] {
            assert!(!id_route_open(r), "{r}");
        }
        assert_eq!(ID_POSTS, ["draft", "submit", "describe"]);
        // The document routes, by method.
        let id = format!("docs/0x{}", "ab".repeat(32));
        let id = id.as_str();
        for (m, r) in [("POST", "docs/statement"), ("POST", "docs/profile"), ("GET", id), ("DELETE", id)] {
            assert!(docs_route_open(m, r), "{m} {r}");
            assert!(!id_route_open(r), "{r} is no identity read");
        }
        for (m, r) in [
            ("GET", "docs/statement"),
            ("DELETE", "docs/profile"),
            ("POST", "docs/0x01"),
            ("PUT", "docs/0x01"),
            ("GET", "docs"),
            ("GET", "docs/"),
            ("GET", "docs/0x01/x"),
            ("POST", "docs/statement/x"),
        ] {
            assert!(!docs_route_open(m, r), "{m} {r}");
        }
        let e = IdAnswer::error(404, "not_found", "none here");
        assert_eq!(e.status, 404);
        let v: serde_json::Value = serde_json::from_slice(&e.body).unwrap();
        assert_eq!(v["error"]["code"], "not_found");
    }

    /// Of the waves, the Waves screen's results ready list reads the due
    /// decisions, one decision and one wave by their ids; with lending
    /// TDH's reads (by number or legacy link, above), nothing else: no
    /// lists, entries, votes, voters, leaderboards or polls.
    #[test]
    fn only_the_results_ready_reads_of_the_waves_are_open() {
        let id = format!("0x{}", "ab".repeat(32));
        let upper = format!("0x{}", "AB".repeat(32));
        let open =
            ["decisions/due".to_string(), format!("decisions/{id}"), format!("waves/{id}"), format!("waves/{upper}")];
        for r in open {
            assert!(id_route_open(&r), "{r}");
        }
        for r in [
            "decisions".to_string(),
            "decisions/upcoming".into(),
            "decisions/due/x".into(),
            "decisions/0x01".into(),
            format!("decisions/{id}x"),
            format!("decisions/{}", "ab".repeat(32)),
            format!("decisions/{id}/settlement"),
            format!("decisions/{id}/entries"),
            format!("decisions/{id}/leaderboard"),
            format!("decisions/{id}/voters/{id}"),
            "waves".into(),
            "waves/0x01".into(),
            format!("waves/0x{}", "zz".repeat(32)),
            format!("waves/{id}/decisions"),
            format!("waves/{id}/members"),
            "entries".into(),
            "votes".into(),
            "polls".into(),
            "groups".into(),
            "decisions/".into(),
            "waves/".into(),
            // odd forms: a trailing slash, other cases, 0X, 63 and 65 digits
            "decisions/due/".into(),
            "decisions/DUE".into(),
            "Decisions/due".into(),
            "DECISIONS/due".into(),
            format!("Decisions/{id}"),
            format!("WAVES/{id}"),
            format!("decisions/{id}/"),
            format!("decisions/0X{}", "ab".repeat(32)),
            format!("waves/0X{}", "ab".repeat(32)),
            format!("decisions/0x{}", "a".repeat(63)),
            format!("waves/0x{}", "a".repeat(63)),
            format!("decisions/0x{}", "a".repeat(65)),
            format!("waves/0x{}", "a".repeat(65)),
            format!("decisions/x0{}", "ab".repeat(32)),
            format!("decisions/{}", "0".repeat(66)),
        ] {
            assert!(!id_route_open(&r), "{r}");
        }
    }
}
