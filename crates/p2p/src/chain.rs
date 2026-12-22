//! The 6529 chain on the p2p host (P61 section 3.5): three gossip topics
//! and three request protocols beside the daily ones, and P53 8.7's keep
//! protocol, named under a tag of the chain's own.
//!
//! | Name | Kind | Carries | Cap |
//! | --- | --- | --- | --- |
//! | `/6529/validator/1/<c>/chain-block` | Gossip | One Block v1 | 16,384 bytes |
//! | `/6529/validator/1/<c>/chain-tx` | Gossip | A list of pool items | 64 items and 16,384 bytes of them, plus the list frame |
//! | `/6529/validator/1/<c>/chain-tdh-attest` | Gossip | One key's TDH attestation (rule version 5) | 211 or 495 bytes; 512 at the gate |
//! | `/6529/validator/1/<c>/chain-eth-attest` | Gossip | One key's Ethereum head attestation (rule version 13) | 278 bytes; 288 at the gate |
//! | `/6529/validator/1/<c>/chain-blocks` | Request and answer | Blocks by slot range or by root | 64 blocks and 1 MiB of them, plus the list frame |
//! | `/6529/validator/1/<c>/chain-status` | Request and answer | A peer's chain status | 255 bytes each way |
//! | `/6529/validator/1/<c>/chain-tdh-lists` | Request and answer | A chunk of an applied TDH day's list | A 41-byte request; 22,371 bytes answered |
//! | `/6529/validator/1/<c>/chain-keep` | Request and answer | A home's keep or unkeep of a rack ([`keep`]) | 1 byte each way |
//! | `/6529/validator/1/<c>/chain-votes` | The vote protocol | Committee aggregates, one a frame (`chain/votes.rs`) | 1,022 bytes a frame |
//! | `/6529/validator/1/<c>/chain-home-block` | The padded block message | A home's own block or a dummy, padded to one size (`chain/home_block.rs`) | 16,386 bytes a frame's payload |
//!
//! `<c>`, the chain's tag ([`ChainTag`]), is the first 8 bytes of
//! `chainActivationId` as 16 lower-case hex digits. A node holding other
//! genesis files has another tag, so its chain messages never mix with
//! these. The daily topics and sync protocols keep their names, limits and
//! scores: the chain's are separate types ([`ChainTopic`],
//! [`ChainProtocol`]), not variants of [`crate::Topic`] or
//! [`crate::SyncProtocol`]. A host built without a [`ChainConfig`]
//! subscribes to no chain topic and serves no chain protocol.
//!
//! **Apart from the daily path.** The chain's topics run on a gossipsub of
//! their own, on a stream of their own ([`ChainConfig::gossip_protocol`]),
//! with their own send queues, limits and peer score (`chain/gossip.rs`): no
//! chain message shares a send queue with a daily one, and nothing the chain
//! does moves a peer's daily score. Every stream of a connection still
//! shares its noise session's buffers, so every byte the chain sends, gossip
//! and answers alike, is paced by one send budget ([`ChainBudget`]) kept
//! well under the uplink: that is what bounds a daily vote's wait. Within
//! it the node's own block goes first, then its other own publishes (lists
//! and attestations), then forwarded blocks, then forwarded lists and
//! attestations, with answers at a floor of their own and otherwise last
//! (`chain/budget.rs`). The mesh follows the budget, since a block's
//! copies go to every mesh peer ([`ChainMesh`]). A home's
//! two hosts get fixed shares of its chain budget, never one pool, and
//! roles ([`ChainRole`]): the onion host forwards, the session host only
//! publishes the home's own items. The chain's requests and answers have
//! budgets of their own too.
//!
//! **Caps.** Each cap is the largest that any rule version this release
//! knows allows (P61 3.2, rule version 1: `blockMaxBytes` 16,384,
//! `txTopicMaxItems` 64, `txTopicMaxBytes` 16,384), plus the frame. They are
//! fixed for the release, not read from the rule set in force: the chain
//! engine enforces that set's exact limits through its verdicts. A test
//! checks them against every rule set this release knows. A later rule
//! version, or a value entry, with larger limits needs a release whose caps
//! allow them, and its activation must come after most nodes run that
//! release: until then the others drop its larger blocks and lists.
//!
//! **Lists.** A chain-tx message and a chain-blocks answer are each a CE
//! `list<bytes>` (P28 2.6): `uint32 count`, then each item as `uint32
//! length || item`. The host checks that frame and its totals
//! ([`check_list`]) and nothing inside an item. On chain-tx an item is a pool
//! item (P61 6.5): a SignedTx (0x4001), an AuthPoolItem (0x4117) or a
//! FaultPoolItem (0x4118), each opening with its 2-byte schema ID; the
//! engine decodes and judges them, and enforces the at most 4 evidence items
//! a message.
//!
//! **Attestations.** From rule version 5 each validator gossips its own TDH
//! attestations on chain-tdh-attest, one key's a message: `uint8 version
//! (1) || uint32 day || uint32 round || bytes32 dayRoot || bytes32
//! historyRoot || uint64 historyCount || uint8 sourceClass || bytes32
//! keyId || bytes96 signature || uint8 hasItem`, then the day's 284-byte
//! item when hasItem is 1. The format is the engine's; the host checks only
//! the version byte, the length and that hasItem agrees with it
//! ([`check_attest`]), and Rejects any other message there. A later format
//! takes a topic of its own. Releases before rc.25 never subscribe to the
//! topic, so its mesh is small at first, or empty: its score gives nothing
//! for time in its mesh or for deliveries (only a Reject costs), so a peer
//! without it scores no lower than one with it, and nothing asks for a mesh
//! on it. An own attestation no peer carries the topic for fails to go,
//! as any publish with no peer does.
//!
//! **Ethereum head attestations.** From rule version 13 each validator
//! gossips its keys' attestations of finalized Ethereum blocks on
//! chain-eth-attest, one key's a message: `uint8 version (1) || EthHead
//! (uint64 number, bytes32 hash, bytes32 stateRoot, bytes32 receiptsRoot,
//! uint64 timestamp) || bytes32 eventsRoot || uint32 round || uint8
//! sourceClass || bytes32 keyId || bytes96 signature`, 278 bytes. The host
//! checks the version, the length and the class ([`check_eth_attest`]);
//! the topic takes chain-tdh-attest's limits, verdict time and score, and
//! hosts that carry no attestations carry neither.

use std::fmt;
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use libp2p::gossipsub::{IdentTopic, MessageId, PeerScoreParams, TopicHash};
use libp2p::request_response::{InboundRequestId, ResponseChannel};
use libp2p::{PeerId, StreamProtocol};
use tokio::sync::mpsc::{self, error::TryRecvError, OwnedPermit};

use crate::host::Event;
use crate::limits::Admission;
use crate::validation::Validation;

mod budget;
mod gossip;
pub(crate) mod home_block;
pub mod keep;
mod limits;
pub mod sighting;
pub(crate) mod votes;

pub(crate) use budget::Class as SendOrder;
pub use budget::ONE_BLOCK_ANSWER_BYTES;
pub(crate) use budget::SHORT_ANSWER_BYTES;
pub use budget::{
    ChainBudget, HOME_BYTES_PER_SEC, HOME_ONION_BYTES_PER_SEC, HOME_ONION_LEAST_BYTES_PER_SEC,
    HOME_SESSION_BYTES_PER_SEC, HOME_SESSION_LEAST_BYTES_PER_SEC, HOME_UPLINK, RACK_FLOOR_BYTES_PER_SEC,
    RACK_PER_PEER_BYTES_PER_SEC, REPLY_CAP_BLOCKS,
};
pub use keep::{KeepAnswer, KeepRequest};
pub use sighting::{ChainSightings, PairCounts, Quantiles, SlotSightings, KEPT_SLOTS, SIGHTING_STALL};

#[doc(hidden)]
pub use gossip::SEND_QUEUE;
pub(crate) use gossip::{ChainAdmitted, ChainGateEvent, ChainGossip, ChainHoldCopy, Padded, CHAIN_FORWARD_WAIT};
pub use home_block::{
    home_block_protocol, home_block_wire_bytes, HomeBlockStats, HOME_BLOCK_COPIES, HOME_BLOCK_FRAMES_PER_SLOT,
    HOME_BLOCK_FRAME_PREFIX, HOME_BLOCK_GRACE_MS, MAX_HOME_BLOCK_PAYLOAD,
};
pub(crate) use home_block::{ChainHomeBlock, HomeBlockEvent};
pub(crate) use limits::Charge;
pub use votes::{
    votes_protocol, VoteForward, VotePiece, VoteSchedule, VoteStats, VoteTicket, MAX_VOTE_PAYLOAD,
    MAX_VOTE_PIECE_BYTES, VOTES_HELD, VOTES_QUEUED_PER_PEER, VOTE_COMMITTEES_PER_PEER, VOTE_FRAME_PREFIX,
    VOTE_MAX_COMMITTEES, VOTE_OVERDRAFT_BYTES, VOTE_TURN_BURST,
};

/// P61 3.2's `blockMaxBytes` (0x0201) in rule version 1: the whole Block
/// v1, the largest a chain-block message carries.
pub const MAX_BLOCK_BYTES: usize = 16_384;
/// P61 3.2's `txTopicMaxItems` (0x030B) in rule version 1: pool items one
/// chain-tx message carries at most.
pub const MAX_TX_ITEMS: usize = 64;
/// P61 3.2's `txTopicMaxBytes` (0x030C) in rule version 1: the bytes of a
/// chain-tx message's items, all together, the list frame not counted.
pub const MAX_TX_BYTES: usize = 16_384;
/// A chain-tdh-attest message without the day's item (rule version 5):
/// the version byte, `uint32 day`, `uint32 round`, the day and history
/// roots, `uint64 historyCount`, `uint8 sourceClass`, the key's ID, its
/// 96-byte signature and `uint8 hasItem`, 0.
pub const ATTEST_BYTES: usize = 1 + 4 + 4 + 32 + 32 + 8 + 1 + 32 + 96 + 1;
const _: () = assert!(ATTEST_BYTES == 211);
/// The same with hasItem 1 and the day's 284-byte item after it.
pub const ATTEST_WITH_ITEM_BYTES: usize = ATTEST_BYTES + 284;
const _: () = assert!(ATTEST_WITH_ITEM_BYTES == 495);
/// The version byte a chain-tdh-attest message opens with.
pub const ATTEST_VERSION: u8 = 1;
/// The largest chain-tdh-attest message the gate lets in (crate choice,
/// agreed with the engine lane): above the longer form, so the length
/// check is [`check_attest`]'s.
pub const MAX_ATTEST_BYTES: usize = 512;
const _: () = assert!(ATTEST_WITH_ITEM_BYTES <= MAX_ATTEST_BYTES);
/// A chain-eth-attest message (rule version 13): the version byte, the
/// 112-byte EthHead, `bytes32 eventsRoot`, `uint32 round`, `uint8
/// sourceClass`, the key's ID and its 96-byte signature.
pub const ETH_ATTEST_BYTES: usize = 1 + 112 + 32 + 4 + 1 + 32 + 96;
const _: () = assert!(ETH_ATTEST_BYTES == 278);
/// The version byte a chain-eth-attest message opens with.
pub const ETH_ATTEST_VERSION: u8 = 1;
/// The largest chain-eth-attest message the gate lets in (crate choice):
/// above the one form, so the length check is [`check_eth_attest`]'s.
pub const MAX_ETH_ATTEST_BYTES: usize = 288;
const _: () = assert!(ETH_ATTEST_BYTES <= MAX_ETH_ATTEST_BYTES);
/// The largest chain-champion-keys message: exactly the
/// champion-keys crate's largest, a runner's proposal of a 60 KiB tx and
/// its 2,229 bytes of fields, 2,048 of them the most seats it leaves out
/// (1,024); node's tests/champion_gate.rs holds them equal.
pub const MAX_CHAMPION_KEYS_BYTES: usize = 2_229 + 60 * 1024;
/// Blocks one chain-blocks answer holds at most (P61 3.5).
pub const MAX_ANSWER_BLOCKS: usize = 64;
/// The bytes of those blocks, all together, the list frame not counted
/// (P61 3.5): 64 blocks at the block cap.
pub const MAX_ANSWER_BYTES: usize = 1024 * 1024;
/// The largest chain-status request or answer: under 256 bytes (crate
/// choice, agreed with the peers lane). A status answer is short: one
/// chunk, written with no turn behind the peer's chain-blocks answers.
pub const MAX_STATUS_BYTES: usize = 255;
const _: () = assert!(MAX_STATUS_BYTES <= SHORT_ANSWER_BYTES);
/// The largest chain-blocks request: a slot range, or up to 64 block roots
/// of 32 bytes with room for their frame (crate choice).
pub const MAX_BLOCKS_REQUEST_BYTES: usize = 4096;
/// A chain-tdh-lists request (P61 3.5): `uint32 cycleDay || uint8 list ||
/// bytes32 root || uint32 chunk`, 41 bytes.
pub const TDH_REQUEST_BYTES: usize = 41;
/// The largest chain-tdh-lists answer (P61 3.5, "at most about 23 KB"): a
/// chunk of 32 actors with full lists, each 672 bytes (an address, `uint32
/// registrations`, and registeredTo and revokedFrom as a `uint32` length
/// and 16 addresses each), after its `uint16` count, then `uint8 m` and 27
/// sibling hashes. A chunk of 256 wallets is 18,435 bytes. The answer
/// takes its turn behind the peer's chain-blocks answers, as 3.5 says.
pub const MAX_TDH_ANSWER_BYTES: usize = 2 + 32 * 672 + 1 + 27 * 32;
const _: () = assert!(MAX_TDH_ANSWER_BYTES == 22_371);
/// Bytes of admitted, unanswered chain requests, all peers together (crate
/// choice). Apart from the daily requests' budget.
pub const MAX_PENDING_REQUEST_BYTES: usize = 1024 * 1024;
/// The same for one peer: four requests at the chain-blocks request cap.
/// An engine asks one peer for a few ranges at a time.
pub const MAX_PENDING_REQUEST_BYTES_PER_PEER: usize = 16 * 1024;
/// Accepted chain-tx lists forwarded a second at most, below what a
/// receiver's per-key rate takes (50), so small lists within the budget
/// don't cost an honest relayer its chain score.
pub const MAX_FORWARDED_LISTS_PER_SEC: u32 = 40;
/// The same for accepted attestations, below chain-tdh-attest's per-key
/// rate (100), counted apart from the lists, so neither topic's forwards
/// crowd out the other's.
pub const MAX_FORWARDED_ATTESTS_PER_SEC: u32 = 80;
/// The accepted attestations a host may forward at once, beside
/// [`MAX_FORWARDED_ATTESTS_PER_SEC`]: a round's start brings every
/// roster key's attestation within about a minute, and a relay busy with
/// its own TDH compute judges those waiting all at once when it is done
/// (about 300 a second). 240 at once and 80 a second after forward about
/// 300 keys' within a second; at 80 at once, about 140 of them were
/// delivered but never forwarded. It stays under a receiver's burst for a
/// peer not yet proven on the topic (256), with room for the relay's own.
pub const MAX_FORWARDED_ATTESTS_BURST: u32 = 240;
const _: () = assert!(MAX_FORWARDED_ATTESTS_BURST >= MAX_FORWARDED_ATTESTS_PER_SEC);
/// Accepted chain-champion-keys messages forwarded a second
/// at most, counted apart from the lists and the attestations. A peer's traffic
/// there must never take the chain's own forwards. Below the
/// topic's per-key rate (72), as the lists' cap is below chain-tx's.
pub const MAX_FORWARDED_CHAMPION_PER_SEC: u32 = 64;
/// The champion messages a host may forward at once, beside
/// [`MAX_FORWARDED_CHAMPION_PER_SEC`]: a 128-seat committee's step (its
/// records and one kind's messages, 256) four times over, under a
/// receiver's burst for the topic (1,536), on which no peer is proven.
pub const MAX_FORWARDED_CHAMPION_BURST: u32 = 1_024;
const _: () = assert!(MAX_FORWARDED_CHAMPION_BURST >= MAX_FORWARDED_CHAMPION_PER_SEC);
/// The share of the send budget's running rate that forwarded champion
/// messages' copies may run ahead by ([`FORWARD_AHEAD`] of it), on a
/// budget of their own: they never take the lists' and attestations'.
pub const CHAMPION_FORWARD_SHARE: f64 = 0.25;
/// How far ahead of the send budget the lists this host forwards may run,
/// at the rate the budget runs at (under the Tor ceiling, its running
/// rate): an accepted list whose copies to the mesh would put them more
/// than this ahead is delivered but not forwarded. Blocks are forwarded
/// however far ahead.
pub const FORWARD_AHEAD: Duration = Duration::from_secs(1);
/// How long a chain request waits for its answer: p2p's chain requests time
/// out after it (`chain-blocks`, `chain-status` and `chain-tdh-lists`
/// alike). A home under a
/// full load of lists answers its peers in turn, at its answers' floor, so
/// an engine that puts a deadline of its own on a chain request must not
/// give a home less than this.
pub const CHAIN_REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// The most chain-blocks requests a host keeps open to one peer at once.
/// A peer writes its chain-blocks answers one at a time, so more would only
/// wait there, and every stream opened costs the peer bytes its send budget
/// never sees: the stream's opening and its protocol negotiation, a few
/// hundred bytes. Sixteen peers opening sixteen each at once were 35 KB
/// ahead of a home's daily votes. The rest wait in this host, unopened
/// ([`crate::HostHandle::chain_request`]). Chain-status has a slot of its
/// own ([`CHAIN_STATUS_OPEN_PER_PEER`]), so a status request never waits
/// behind these.
pub const CHAIN_REQUESTS_OPEN_PER_PEER: usize = 2;
/// The most chain-status requests a host keeps open to one peer at once.
/// One: a status is the peer's finalized checkpoint and head at one
/// moment, so a second asked before the first is answered would only come
/// back a little later with much the same.
pub const CHAIN_STATUS_OPEN_PER_PEER: usize = 1;
/// The most chain-tdh-lists requests a host keeps open to one peer at
/// once: one, as P61 3.5 has a requester keep at most one chunk request
/// outstanding a peer.
pub const CHAIN_TDH_OPEN_PER_PEER: usize = 1;
/// The most chain requests a host takes from one peer at once, the three
/// protocols together: one more of each protocol than a peer keeps open
/// ([`CHAIN_REQUESTS_OPEN_PER_PEER`], [`CHAIN_STATUS_OPEN_PER_PEER`],
/// [`CHAIN_TDH_OPEN_PER_PEER`]), for the moment between an answer's last
/// byte and its end being counted here. A status answer is written apart
/// from the other answers, so one of each can be in that moment at once.
/// Past it a request is refused before its answer is queued, and counted
/// (`PeerStats::requests_refused`). A peer that holds all seven as
/// chain-blocks requests still pins at most
/// [`ChainConfig::answer_bytes_pinned_per_peer`] of answers, 4 MiB: three
/// at the answer cap (1 MiB of blocks and a 260-byte frame each), the
/// fourth refused. Five such peers nearly fill the host's 16 MiB. The send
/// budget is not moved, as every answer waits for it while it is written.
pub const CHAIN_REQUESTS_ADMITTED_PER_PEER: usize =
    CHAIN_REQUESTS_OPEN_PER_PEER + CHAIN_STATUS_OPEN_PER_PEER + CHAIN_TDH_OPEN_PER_PEER + 3;
/// The most chain requests of one protocol to one peer that wait in this
/// host for a slot; past it a request fails at once. The three protocols
/// together, 192 a peer: at their request caps about 275 KiB.
pub const CHAIN_REQUESTS_WAITING_PER_PEER: usize = 64;
/// How long a chain answer may take to write, from when the engine hands it
/// over: its turn at its peer, its turn at the floor, and its bytes. An
/// answer that could not be written in the time left at the floor's rate
/// is given up before its first byte, so a requester never times out while
/// its answer is half sent. Below [`CHAIN_REQUEST_TIMEOUT`], with room for
/// the engine's own queue.
pub const CHAIN_ANSWER_TIME: Duration = Duration::from_secs(45);
const _: () = assert!(CHAIN_ANSWER_TIME.as_secs() < CHAIN_REQUEST_TIMEOUT.as_secs());
/// How long a full block may take to reach every peer of the mesh: a node's
/// own block goes to all of them, so the mesh is no larger than its budget
/// sends a full block to in this time ([`ChainMesh::for_budget`]).
pub const BLOCK_TO_MESH_TIME: Duration = Duration::from_millis(3500);
/// How long a forwarded block, or one sent in reply to an IWANT, may wait
/// in a peer's queue for the send budget, from when it was queued:
/// voteDeadlineMs (rule version 1's 17,000 ms). A block a peer still needs
/// past its slot's vote deadline is the next slot's maker's parent: from
/// rule version 4 a slot's backup sends its block at backupDelayMs (15 s,
/// P61 8.2), and the next maker needs it by its own slot's start. The wait
/// counts from queueing, so a block queued at 15 s keeps its 17 s here,
/// well past that start; no voter needs it once the wait is over. Then it
/// is dropped, counted (`PeerStats::unsent`) and logged.
pub const BLOCK_FORWARD_WAIT: Duration = Duration::from_secs(17);
/// How many forwarded blocks may wait in one peer's queue at once, besides
/// the message its connection is sending; as many blocks sent in reply to
/// an IWANT. Past it a new one is not queued: it is counted
/// (`PeerStats::unsent`) and logged.
pub const BLOCKS_WAITING_PER_PEER: usize = 4;
/// The most outbound connections a rack holds (P53 8.7, an estimate): one
/// to every other rack, which are each other's direct peers on chain-block,
/// not section 8.4's 32. A host takes it when its own peer ID is on the
/// release's relay list ([`crate::HostHandle::set_racks`]).
pub const RACK_OUTBOUND_CONNECTIONS: u32 = 256;
/// The most dials to other racks a rack has under way at once (review
/// Medium 1): a quarter of the pending outbound connections
/// ([`crate::provisional::MAX_PENDING_CONNECTIONS`]), so racks on the list
/// that are down never hold the slots the host's other dials need.
pub const RACK_DIALS_PENDING: usize = 8;
/// A rack whose dial failed is dialed again this long after, doubling with
/// each failure in a row up to [`RACK_REDIAL_MAX`]; a connection to it,
/// either way, starts it again. One dial to a rack is under way at a time.
pub const RACK_REDIAL_FIRST: Duration = Duration::from_secs(10);
/// The longest a rack that keeps failing waits for its next dial.
pub const RACK_REDIAL_MAX: Duration = Duration::from_secs(600);
/// How long a chain-block message waits for the engine's verdict before it
/// counts as Ignore (agreed with the peers lane).
pub const BLOCK_VERDICT_TIME: Duration = Duration::from_secs(2);
/// The same for a chain-tx message.
pub const TX_VERDICT_TIME: Duration = Duration::from_secs(1);
/// The same for a chain-tdh-attest message: 25 s. An attestation is
/// forwarded only on a verdict in time, and the engine judges attestations
/// between its passes' other work. A relay's own TDH compute for the day
/// runs at the round's start, when the homes publish theirs: 10-16 s on
/// our sentries on 23 and 24 November 2026, and every attestation that
/// came meanwhile missed a 1 s verdict, was kept by the relay alone and
/// never reached a proposer. 25 s covers that with 9 s to spare and stays
/// 5 s (five heartbeats) under the message cache ([`crate::provisional::MCACHE_WINDOW`],
/// 30 s), which a verdict must beat to be forwarded at all.
pub const ATTEST_VERDICT_TIME: Duration = Duration::from_secs(25);
/// The slots a vote piece waits for the engine's verdict before it counts
/// as Ignore: 2, the engine's hold for a piece whose head or target it
/// doesn't know yet, which P53 8.8 says "is tried again when a block
/// arrives" (at most 64 a peer, for 2 slots). A piece the engine accepts
/// within them is still forwarded; the engine answers every other piece at
/// once, an Early one too (8.8's check 5 delays only its effect on fork
/// choice, never its forwarding).
pub const VOTE_VERDICT_SLOTS: u32 = 2;
/// Vote pieces waiting for the engine's verdict at most, all peers
/// together: the engine's vote inbox (1,024). Each holds its piece, at
/// most [`MAX_VOTE_PIECE_BYTES`], and about 150 bytes of bookkeeping (its
/// ticket, peer, keys, due time, and its place in the due order and the
/// seen copies): about 1.2 MB at the bound, on a rack as at home. When it
/// is full, the inbound peer holding most gives up its oldest piece to a
/// peer this host dialed while inbound pieces fill more than a quarter of
/// it, or to an inbound peer holding fewer, so identities filling it with
/// pieces the engine holds can't keep out the peers this host dialed, nor
/// each other, and dialed peers can't take the last quarter.
pub const VOTES_PENDING: usize = 1_024;
/// The same for one peer's: about 73 KB.
pub const VOTES_PENDING_PER_PEER: usize = 64;

/// The bytes a list of `items` items adds to their own: the count and one
/// length per item.
pub const fn list_frame_bytes(items: usize) -> usize {
    4 + 4 * items
}

/// A chain's tag: the first 8 bytes of its `chainActivationId` (P61 3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ChainTag(pub [u8; 8]);

impl ChainTag {
    /// The tag of the chain whose `chainActivationId` is `id`.
    pub fn of_activation_id(id: &[u8; 32]) -> Self {
        let mut tag = [0u8; 8];
        tag.copy_from_slice(&id[..8]);
        Self(tag)
    }
}

/// The Kademlia key under which the wave relays of the chain tagged `tag`
/// announce themselves, as provider records:
/// `/6529/validator/1/<tag>/wave/relays` (wave-net's `relays_key` gives the
/// same bytes). A relay is a Kademlia client of the validator network: it
/// never enters a validator's routing table, and validators never dial it.
/// A server keeps these records only when its
/// [`crate::HostConfig::kad_provider_keys`] lists the key.
pub fn wave_relays_key(tag: &ChainTag) -> Vec<u8> {
    format!("/6529/validator/1/{tag}/wave/relays").into_bytes()
}

impl fmt::Display for ChainTag {
    /// 16 lower-case hex digits, as names carry it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}

/// A chain gossip topic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChainTopic {
    /// Blocks: one Block v1 a message.
    Block,
    /// Transactions, authorizations and evidence: a list of pool items a
    /// message.
    Tx,
    /// TDH attestations (rule version 5): one validator key's a message,
    /// gossiped by the validator that holds the key.
    TdhAttest,
    /// Ethereum head attestations (rule version 13): one validator key's a
    /// message, gossiped by the validator that holds the key.
    EthAttest,
    /// Champion signing services (the champion-keys crate): a
    /// holder's record, a runner's proposal, or one key creation or signing
    /// message. No chain rule reads it, and a host carries it only where its
    /// config says so ([`ChainConfig::with_champion_keys`]).
    ChampionKeys,
}

impl ChainTopic {
    /// How many topics there are.
    pub const COUNT: usize = 5;

    /// Every topic, in a fixed order.
    pub const ALL: [ChainTopic; Self::COUNT] =
        [ChainTopic::Block, ChainTopic::Tx, ChainTopic::TdhAttest, ChainTopic::EthAttest, ChainTopic::ChampionKeys];

    /// The topics a host carries by default: every one but
    /// chain-champion-keys ([`ChainConfig::with_champion_keys`]).
    pub const CARRIED: [ChainTopic; 4] =
        [ChainTopic::Block, ChainTopic::Tx, ChainTopic::TdhAttest, ChainTopic::EthAttest];

    /// The topic's last name component.
    pub fn name(self) -> &'static str {
        match self {
            ChainTopic::Block => "chain-block",
            ChainTopic::Tx => "chain-tx",
            ChainTopic::TdhAttest => "chain-tdh-attest",
            ChainTopic::EthAttest => "chain-eth-attest",
            ChainTopic::ChampionKeys => "chain-champion-keys",
        }
    }

    /// The full topic string of the chain tagged `tag`.
    pub fn full_name(self, tag: &ChainTag) -> String {
        format!("/6529/validator/1/{tag}/{}", self.name())
    }

    /// Whether it carries validators' attestations (TDH or Ethereum head),
    /// which share their limits and a host's choice to carry them.
    pub fn is_attest(self) -> bool {
        matches!(self, ChainTopic::TdhAttest | ChainTopic::EthAttest)
    }

    /// Its place in [`Self::ALL`].
    fn index(self) -> usize {
        match self {
            ChainTopic::Block => 0,
            ChainTopic::Tx => 1,
            ChainTopic::TdhAttest => 2,
            ChainTopic::EthAttest => 3,
            ChainTopic::ChampionKeys => 4,
        }
    }
}

impl fmt::Display for ChainTopic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A chain request protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ChainProtocol {
    /// Blocks by slot range or by block root; answered with a list of
    /// blocks.
    Blocks,
    /// A peer's chain status (its finalized checkpoint, head root and head
    /// slot, in the network design's fields).
    Status,
    /// A chunk of an applied TDH day's wallet, change, pair or actor list
    /// (P61 3.5, 5.2): a 41-byte request; the chunk with the hashes that
    /// tie it to the list's root, or the byte 0x00.
    TdhLists,
}

impl ChainProtocol {
    /// The three protocols.
    pub const ALL: [ChainProtocol; 3] = [ChainProtocol::Blocks, ChainProtocol::Status, ChainProtocol::TdhLists];

    /// The protocol's last name component.
    pub fn name(self) -> &'static str {
        match self {
            ChainProtocol::Blocks => "chain-blocks",
            ChainProtocol::Status => "chain-status",
            ChainProtocol::TdhLists => "chain-tdh-lists",
        }
    }

    /// Whether its answers are short: one chunk each, written with no turn
    /// behind the peer's other answers, on the short answers' half of the
    /// floor ([`ChainBudget`]). Chain-status only. A short protocol's
    /// answer cap is within the short answers' size, and an answer over it
    /// takes a turn all the same.
    pub fn short_answers(self) -> bool {
        match self {
            ChainProtocol::Blocks | ChainProtocol::TdhLists => false,
            ChainProtocol::Status => true,
        }
    }

    /// The protocol string negotiated on the stream, for the chain tagged
    /// `tag`.
    pub fn full_name(self, tag: &ChainTag) -> String {
        format!("/6529/validator/1/{tag}/{}", self.name())
    }

    /// Its place in [`Self::ALL`]: the class its requests are admitted
    /// under, each capped apart.
    pub fn index(self) -> usize {
        match self {
            ChainProtocol::Blocks => 0,
            ChainProtocol::Status => 1,
            ChainProtocol::TdhLists => 2,
        }
    }

    /// As a libp2p stream protocol.
    pub fn stream_protocol(self, tag: &ChainTag) -> StreamProtocol {
        StreamProtocol::try_from_owned(self.full_name(tag)).expect("a chain protocol name starts with '/'")
    }
}

impl fmt::Display for ChainProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The window of one topic's chain messages waiting for the engine's
/// verdict, and how it is shared out. A budget key is a peer, or a public
/// address for clearnet peers, as the daily gossip budget counts them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PendingLimits {
    /// Messages of one budget key whose peer is proven on the topic (16 of
    /// its messages accepted there).
    pub per_key: usize,
    /// The bytes of one key's messages.
    pub per_key_bytes: usize,
    /// Messages of one budget key whose peer is not proven yet.
    pub per_unproven_key: usize,
    /// Messages of unproven keys, all together.
    pub unproven: usize,
    /// Messages of peers this host did not dial, all together: the rest of
    /// the window stays for the peers it chose.
    pub inbound: usize,
    /// Messages of all peers together.
    pub total: usize,
    /// Their bytes.
    pub total_bytes: usize,
}

/// One chain topic's gossip limits, built as the daily ones are
/// ([`crate::limits::GossipLimiter`]), apart from them and from the other
/// topics'.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopicLimits {
    /// Messages one budget key may send a second, copies included.
    pub per_sec: u32,
    /// Their burst once the key's peer is proven on the topic.
    pub burst: u32,
    /// Their burst before.
    pub slow_start_burst: u32,
    /// New messages a second, all peers together, shared fairly among the
    /// keys sending them under contention.
    pub new_per_sec: u32,
    /// Their burst.
    pub new_burst: u32,
    /// Of them, the unproven peers' share.
    pub unproven_per_sec: u32,
    /// Its burst.
    pub unproven_burst: u32,
    /// New bytes a second, all peers together.
    pub bytes_per_sec: u32,
    /// Their burst.
    pub byte_burst: u32,
    /// The messages waiting for a verdict.
    pub pending: PendingLimits,
}

/// The chain the host carries: its tag, and the caps, verdict times and
/// queue bounds of its topics and protocols. [`ChainConfig::new`] gives
/// the values agreed with the peers lane; tests lower them.
#[derive(Clone, Debug)]
pub struct ChainConfig {
    /// The chain's tag, which every chain name carries.
    pub tag: ChainTag,
    /// The largest Block v1 a chain-block message carries.
    pub max_block_bytes: usize,
    /// Pool items one chain-tx message carries at most.
    pub max_tx_items: usize,
    /// Their bytes, all together, the list frame not counted.
    pub max_tx_bytes: usize,
    /// Blocks one chain-blocks answer holds at most.
    pub max_answer_blocks: usize,
    /// Their bytes, all together, the list frame not counted.
    pub max_answer_bytes: usize,
    /// The largest chain-blocks request.
    pub max_blocks_request_bytes: usize,
    /// The largest chain-status request or answer.
    pub max_status_bytes: usize,
    /// The largest chain-tdh-lists request ([`TDH_REQUEST_BYTES`]).
    pub max_tdh_request_bytes: usize,
    /// The largest chain-tdh-lists answer.
    pub max_tdh_answer_bytes: usize,
    /// The largest chain-tdh-attest message ([`MAX_ATTEST_BYTES`]).
    pub max_attest_bytes: usize,
    /// How long a chain-block message waits for the engine's verdict; then
    /// it counts as Ignore.
    pub block_verdict_time: Duration,
    /// The same for chain-tx.
    pub tx_verdict_time: Duration,
    /// The same for chain-tdh-attest.
    pub attest_verdict_time: Duration,
    /// Chain-block's gossip limits.
    pub block: TopicLimits,
    /// Chain-tx's gossip limits.
    pub tx: TopicLimits,
    /// Chain-tdh-attest's gossip limits.
    pub attest: TopicLimits,
    /// The chain-champion-keys gossip limits, used only where the
    /// host carries the topic ([`Self::with_champion_keys`]).
    pub champion: TopicLimits,
    /// Chain messages delivered and not yet read by the application.
    pub message_buffer: usize,
    /// Chain requests delivered and not yet read by the application.
    pub request_buffer: usize,
    /// What the chain may send, all peers together and each peer:
    /// forwards, IWANT replies, its own publishes and its answers, the
    /// node's own block first ([`ChainBudget`]). Clones share it. A home's
    /// two hosts each get their own fixed share, never one budget
    /// ([`ChainBudget::home_session`], [`ChainBudget::home_onion`]); a rack
    /// has one ([`ChainBudget::rack_for_uplink`]). Accepted lists more than
    /// a second of it ahead ([`FORWARD_AHEAD`]) are delivered but not
    /// forwarded; blocks are always forwarded.
    pub budget: ChainBudget,
    /// What the host does with chain gossip ([`ChainRole`]).
    pub role: ChainRole,
    /// Whether this host sends its own vote pieces padded, D164(a): k
    /// frames of the schedule's padded size every slot, its pieces and
    /// dummies for the rest, to its first [`PUBLISH_FANOUT`] peers by how
    /// long they've been connected, so which slot carries its vote doesn't
    /// show. A [`ChainRole::PublishOnly`] host always does. A Forwarding
    /// host with it still takes and forwards others' pieces and blocks as
    /// any host does: a home's session host over Tor (node-net). Off by
    /// default.
    pub pad_own_votes: bool,
    /// Whether this host sends the node's own block in the padded block
    /// message (`chain/home_block.rs`, W10): one message of the schedule's
    /// `blockMaxHomeBytes` every slot to [`HOME_BLOCK_COPIES`] peers, its
    /// block in its turn and a dummy otherwise, and the block no other
    /// way, so which slots are its turns doesn't show. Every host carrying
    /// the chain takes the message and passes a block in it on, whether
    /// or not it sends one. A home's session host over Tor whose holder
    /// turned `[tor] hide_block_turns` on (node-net). Off by default.
    pub pad_own_blocks: bool,
    /// Own blocks a host that pads them sent unpadded all the same: late,
    /// or gossiped as they were (it couldn't be padded, or no peer took the
    /// message), each counted once it went. Each showed a turn. Clones
    /// share it; node-net gives every host one counter, and keeps its count
    /// across starts.
    pub turns_shown: Arc<AtomicU64>,
    /// Whether own blocks gossiped as they are count in
    /// [`Self::turns_shown`] though this host doesn't pad them: node-net
    /// sets it wherever the holder turned `[tor] hide_block_turns` on,
    /// padding in force or not (a Bootstrap, Tor not the way out), as each
    /// such block shows its turn. A host that pads its own blocks counts
    /// them either way. Off by default.
    pub count_turns: bool,
    /// On chain-tx, whether a list this host accepted goes to every mesh
    /// peer that dialed it, the one that sent the list first included,
    /// unless that peer's IDONTWANT stops it (P61 3.5 in
    /// draft A): this host's copy may be the one that peer's hold clock
    /// needs (P61 6.5). A link then carries at most one more copy of a
    /// list. On by default. node-net's `chain::config_for` turns it off for
    /// a home's plans, so on its onion host and session host, and on a home
    /// Bootstrap's one host, whose senders nearly all dialed them: it would
    /// cost a home's Tor uplink a copy of nearly every list. Either way, on
    /// chain-tx, a list's first copy from a peer this host did not dial
    /// brings no IDONTWANT to the peers this host dialed (P61 3.5).
    pub forward_to_dialers: bool,
    /// Chain-blocks requests this host keeps open to one peer at once
    /// ([`CHAIN_REQUESTS_OPEN_PER_PEER`]); the rest wait here, unopened.
    pub max_open_requests_per_peer: usize,
    /// Chain-status requests this host keeps open to one peer at once
    /// ([`CHAIN_STATUS_OPEN_PER_PEER`]), apart from chain-blocks'.
    pub max_open_status_per_peer: usize,
    /// Chain-tdh-lists requests this host keeps open to one peer at once
    /// ([`CHAIN_TDH_OPEN_PER_PEER`]), apart from the others'.
    pub max_open_tdh_per_peer: usize,
    /// Chain requests this host takes from one peer at once
    /// ([`CHAIN_REQUESTS_ADMITTED_PER_PEER`]); past it a request is refused
    /// before its answer is queued, and counted.
    pub max_admitted_requests_per_peer: usize,
    /// Bytes of unwritten chain answers one peer may hold in memory: past
    /// it, an answer is refused.
    pub answer_bytes_pinned_per_peer: usize,
    /// The same, all peers together.
    pub answer_bytes_pinned: usize,
    /// The slots a vote piece waits for the engine's verdict
    /// ([`VOTE_VERDICT_SLOTS`]), by the vote schedule's slot; then it
    /// counts as Ignore.
    pub vote_verdict_slots: u32,
    /// Vote pieces waiting for a verdict at most, and the chain's vote
    /// queue's room ([`VOTES_PENDING`]).
    pub vote_buffer: usize,
    /// The same for one peer's pieces ([`VOTES_PENDING_PER_PEER`]).
    pub votes_pending_per_peer: usize,
    /// On a rack, announce blocks to every other peer (P53 8.7). Tests turn
    /// it off to show what it is for.
    #[doc(hidden)]
    pub rack_ihave_to_all: bool,
    /// On a rack, the other racks are its direct peers on chain-block (P53
    /// 8.7). Tests turn it off, keeping the announcements to every peer, to
    /// show what direct peering is for.
    #[doc(hidden)]
    pub rack_direct_peering: bool,
    /// How long a forwarded block, or a block sent in reply to an IWANT,
    /// may wait to be sent: [`BLOCK_FORWARD_WAIT`], the vote deadline. A
    /// test of a later deadline moves it with the deadline (P53 8.7 ties
    /// the two).
    #[doc(hidden)]
    pub block_forward_wait: Duration,
    /// Tests only: the kept set's cap, in place of the budget's
    /// ([`keep::kept_cap`]), so a test fills it with a few peers.
    #[doc(hidden)]
    pub kept_cap: Option<usize>,
    /// Tests only: count any inbound connection as one that came in over
    /// the rack's onion listener, for the keep protocol. The memory
    /// transport has no onion.
    #[doc(hidden)]
    pub keep_over_any_inbound: bool,
    /// Tests only: `false` makes a host of a release before
    /// chain-tdh-attest (rc.24), which doesn't subscribe to the topic and
    /// refuses a peer's subscription, message or control action on it.
    #[doc(hidden)]
    pub carries_attests: bool,
    /// Whether the host carries chain-champion-keys: off unless the host's
    /// config turns it on, and set only by [`Self::with_champion_keys`],
    /// which grows the application's queue to hold the topic's messages.
    carries_champion_keys: bool,
    /// Tests only: `false` gives chain-tx gossipsub's own rules, as before
    /// P61 3.5's (no IDONTWANT kept from the peers this host dialed, no
    /// forward back to a peer that dialed it), to measure what they cost.
    #[doc(hidden)]
    pub chosen_copies: bool,
}

/// What a host does with chain gossip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainRole {
    /// Subscribed to the chain topics, meshed, forwarding what the engine
    /// accepts: a rack, and a home's onion host.
    Forwarding,
    /// Not subscribed to chain gossip: it receives none and forwards none,
    /// and publishes its own items through gossipsub's fanout to at most
    /// [`PUBLISH_FANOUT`] of its peers that carry the chain. The node uses
    /// it nowhere since a home's session host forwards (node-net
    /// `chain::config_for`); it stays for tests and tools. Its chain
    /// requests and answers work as a forwarding host's do, with its own
    /// peers only.
    PublishOnly,
}

/// How many peers a [`ChainRole::PublishOnly`] host publishes to at most:
/// gossipsub's fanout. With fewer up, it publishes to those there are, and
/// the next publish tops the fanout up.
pub const PUBLISH_FANOUT: usize = 3;

/// The chain gossipsub's mesh size: gossipsub's D_low, D, D_high and
/// D_out. A node publishes its own block to every peer of its mesh and
/// forwards a block to every one but its sender, so the mesh is held to
/// what the budget sends a full block to within [`BLOCK_TO_MESH_TIME`]
/// ([`ChainMesh::for_budget`]): gossipsub's mesh of up to 12 would take a
/// home's onion host about 10 s for one full block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainMesh {
    /// Below it, the mesh grafts more peers.
    pub n_low: usize,
    /// What the mesh grafts up to, and prunes down to.
    pub n: usize,
    /// The most peers in the mesh: past it, grafts are refused and the
    /// heartbeat prunes down to `n`.
    pub n_high: usize,
    /// Peers this node dialed that the mesh keeps at least.
    pub outbound_min: usize,
}

impl ChainMesh {
    /// The smallest top a mesh is given.
    pub const MIN_HIGH: usize = 4;
    /// The largest: gossipsub's own.
    pub const MAX_HIGH: usize = 12;

    /// The mesh for `budget`: D_high the copies of a full block, with its
    /// frame and envelope (16.5 KB), that the budget sends within
    /// [`BLOCK_TO_MESH_TIME`], from 4 to 12 (gossipsub's own); the rest
    /// follow it ([`Self::with_high`]). A rack's budget takes 12 from its
    /// floor of 16 MiB/s up; a home's onion host's 20,000 B/s takes 4.
    pub fn for_budget(budget: &ChainBudget) -> Self {
        let copy = crate::behaviour::encoded_message_len(MAX_BLOCK_BYTES, 64) as f64;
        let copies = budget.bytes_per_sec() as f64 * BLOCK_TO_MESH_TIME.as_secs_f64() / copy;
        Self::with_high((copies as usize).clamp(Self::MIN_HIGH, Self::MAX_HIGH))
    }

    /// The mesh whose top is `n_high`: D_out 2 (1 below 6), D up to 6 with
    /// room for D_out above it, D_low one below D. At 12 that is
    /// gossipsub's defaults (5, 6, 12, 2). The heartbeat's outbound top-up
    /// never takes the mesh past `n_high`.
    pub fn with_high(n_high: usize) -> Self {
        let outbound_min = if n_high >= 6 { 2 } else { 1 };
        let n = (n_high - outbound_min).min(6);
        Self { n_low: n - 1, n, n_high, outbound_min }
    }

    /// A [`ChainRole::PublishOnly`] host's: its fanout is D, [`PUBLISH_FANOUT`].
    pub fn publish_only() -> Self {
        Self { n_low: PUBLISH_FANOUT - 1, n: PUBLISH_FANOUT, n_high: PUBLISH_FANOUT + 1, outbound_min: 1 }
    }
}

impl ChainConfig {
    /// The chain tagged `tag`, with the agreed caps and verdict times. The
    /// pending windows follow the engine's own queues (64 blocks, 8 from one
    /// peer, as P61 2.8's buffer; 256 transaction lists; 4,096
    /// attestations). The transaction rate counts copies: each mesh peer
    /// relays the network's lists, so it is set from the network's rate
    /// (about 1.4 transactions a second with every slot full) with wide
    /// headroom. Attestations come in a burst at a round's start, every
    /// roster key's (up to 13,796) within a few slots, so their limits are
    /// the daily votes' values (`provisional`), kept apart from them: one
    /// peer's burst, and the new messages' burst, hold a whole roster's.
    /// `budget` is the host's send
    /// budget: [`ChainBudget::home_onion`] or [`ChainBudget::home_session`]
    /// for a home's two hosts, [`ChainBudget::rack_for_uplink`] for a rack.
    /// The mesh follows from it ([`ChainMesh::for_budget`]). The role is
    /// [`ChainRole::Forwarding`]; a home's session host over Tor sets
    /// [`ChainConfig::pad_own_votes`].
    pub fn new(tag: ChainTag, budget: ChainBudget) -> Self {
        Self {
            tag,
            max_block_bytes: MAX_BLOCK_BYTES,
            max_tx_items: MAX_TX_ITEMS,
            max_tx_bytes: MAX_TX_BYTES,
            max_answer_blocks: MAX_ANSWER_BLOCKS,
            max_answer_bytes: MAX_ANSWER_BYTES,
            max_blocks_request_bytes: MAX_BLOCKS_REQUEST_BYTES,
            max_status_bytes: MAX_STATUS_BYTES,
            max_tdh_request_bytes: TDH_REQUEST_BYTES,
            max_tdh_answer_bytes: MAX_TDH_ANSWER_BYTES,
            max_attest_bytes: MAX_ATTEST_BYTES,
            block_verdict_time: BLOCK_VERDICT_TIME,
            tx_verdict_time: TX_VERDICT_TIME,
            attest_verdict_time: ATTEST_VERDICT_TIME,
            block: TopicLimits {
                per_sec: 2,
                burst: 64,
                slow_start_burst: 16,
                new_per_sec: 8,
                new_burst: 128,
                unproven_per_sec: 2,
                unproven_burst: 64,
                bytes_per_sec: 256 * 1024,
                byte_burst: 2 * 1024 * 1024,
                pending: PendingLimits {
                    per_key: 8,
                    per_key_bytes: 8 * MAX_BLOCK_BYTES,
                    per_unproven_key: 2,
                    unproven: 32,
                    inbound: 48,
                    total: 64,
                    total_bytes: 64 * MAX_BLOCK_BYTES,
                },
            },
            tx: TopicLimits {
                per_sec: 50,
                burst: 1024,
                slow_start_burst: 128,
                new_per_sec: 100,
                new_burst: 2048,
                unproven_per_sec: 20,
                unproven_burst: 512,
                bytes_per_sec: 1024 * 1024,
                byte_burst: 8 * 1024 * 1024,
                pending: PendingLimits {
                    per_key: 32,
                    per_key_bytes: 256 * 1024,
                    per_unproven_key: 4,
                    unproven: 128,
                    inbound: 192,
                    total: 256,
                    total_bytes: 2 * 1024 * 1024,
                },
            },
            attest: TopicLimits {
                per_sec: 100,
                burst: 16_384,
                slow_start_burst: 256,
                new_per_sec: 200,
                new_burst: 16_384,
                unproven_per_sec: 20,
                unproven_burst: 1_024,
                bytes_per_sec: 128 * 1024,
                byte_burst: 8 * 1024 * 1024,
                pending: PendingLimits {
                    per_key: 256,
                    per_key_bytes: 256 * MAX_ATTEST_BYTES,
                    per_unproven_key: 32,
                    unproven: 2_048,
                    inbound: 3_072,
                    total: 4_096,
                    total_bytes: 4_096 * MAX_ATTEST_BYTES,
                },
            },
            // Sized from the champion-keys crate's messages a wait: each seat
            // sends at most one of each kind (its 9, a holder's record, a
            // runner's proposal) a wait, so a 128-seat committee (the
            // design's; a devnet's is 16 by default) sends at most 1,408 in
            // the devnet's default wait of 20 s, 70 a second. One wait's fit
            // a burst, one key's or all keys' together. No peer is ever
            // proven on the topic (`limits.rs`), so the unproven figures are
            // the same. Bytes: a 128-seat round 2 step is 128 messages of
            // 6,647 bytes at most, 851 KB, within the 2 MiB burst, which
            // refills in 16 s. Under chain-tx's 100 new a second and 1 MiB/s.
            champion: TopicLimits {
                per_sec: 72,
                burst: 1_536,
                slow_start_burst: 1_536,
                new_per_sec: 72,
                new_burst: 1_536,
                unproven_per_sec: 72,
                unproven_burst: 1_536,
                bytes_per_sec: 128 * 1024,
                byte_burst: 2 * 1024 * 1024,
                pending: PendingLimits {
                    per_key: 128,
                    per_key_bytes: 1024 * 1024,
                    per_unproven_key: 128,
                    unproven: 256,
                    inbound: 192,
                    total: 256,
                    total_bytes: 4 * 1024 * 1024,
                },
            },
            message_buffer: 64 + 256 + 2 * 4_096,
            request_buffer: 256,
            budget,
            role: ChainRole::Forwarding,
            pad_own_votes: false,
            pad_own_blocks: false,
            turns_shown: Arc::default(),
            count_turns: false,
            forward_to_dialers: true,
            max_open_requests_per_peer: CHAIN_REQUESTS_OPEN_PER_PEER,
            max_open_status_per_peer: CHAIN_STATUS_OPEN_PER_PEER,
            max_open_tdh_per_peer: CHAIN_TDH_OPEN_PER_PEER,
            max_admitted_requests_per_peer: CHAIN_REQUESTS_ADMITTED_PER_PEER,
            answer_bytes_pinned_per_peer: 4 * 1024 * 1024,
            answer_bytes_pinned: 16 * 1024 * 1024,
            vote_verdict_slots: VOTE_VERDICT_SLOTS,
            vote_buffer: VOTES_PENDING,
            votes_pending_per_peer: VOTES_PENDING_PER_PEER,
            rack_ihave_to_all: true,
            rack_direct_peering: true,
            block_forward_wait: BLOCK_FORWARD_WAIT,
            kept_cap: None,
            keep_over_any_inbound: false,
            carries_attests: true,
            carries_champion_keys: false,
            chosen_copies: true,
        }
    }

    /// The vote protocol's name: `/6529/validator/1/<tag>/chain-votes`.
    pub fn votes_protocol(&self) -> StreamProtocol {
        votes::votes_protocol(&self.tag)
    }

    /// Whether the host's own vote pieces go padded
    /// ([`ChainConfig::pad_own_votes`]): a publish-only host's always do.
    pub fn pads_own_votes(&self) -> bool {
        self.role == ChainRole::PublishOnly || self.pad_own_votes
    }

    /// The padded block message's name:
    /// `/6529/validator/1/<tag>/chain-home-block`.
    pub fn home_block_protocol(&self) -> StreamProtocol {
        home_block::home_block_protocol(&self.tag)
    }

    /// The protocol ID the chain's gossipsub speaks (P61 3.5, in
    /// draft B): `/6529/validator/1/<tag>/chain-gossip/1.2`, gossipsub 1.2's
    /// wire on its own stream, announcing no other protocol ID (no
    /// `/meshsub`). It carries the chain's gossip topics. An IDONTWANT is
    /// sent on the first copy of a message over 1,000 bytes, and honoured. A
    /// later wire takes a new version. Not a topic: the topics are
    /// [`ChainTopic`]'s.
    pub fn gossip_protocol(&self) -> String {
        format!("/6529/validator/1/{}/chain-gossip/1.2", self.tag)
    }

    /// The largest payload `topic` carries: a whole block, a full list with
    /// its frame, or an attestation. Larger messages are rejected on
    /// receipt and refused on publish.
    pub fn max_message_bytes(&self, topic: ChainTopic) -> usize {
        match topic {
            ChainTopic::Block => self.max_block_bytes,
            ChainTopic::Tx => self.max_tx_bytes + list_frame_bytes(self.max_tx_items),
            ChainTopic::TdhAttest => self.max_attest_bytes,
            ChainTopic::EthAttest => self.max_attest_bytes.min(MAX_ETH_ATTEST_BYTES),
            ChainTopic::ChampionKeys => MAX_CHAMPION_KEYS_BYTES,
        }
    }

    /// The largest request `protocol` carries.
    pub fn max_request_bytes(&self, protocol: ChainProtocol) -> usize {
        match protocol {
            ChainProtocol::Blocks => self.max_blocks_request_bytes,
            ChainProtocol::Status => self.max_status_bytes,
            ChainProtocol::TdhLists => self.max_tdh_request_bytes,
        }
    }

    /// The chain requests of `protocol` this host takes from one peer at
    /// once: one more than a peer keeps open, for the moment between an
    /// answer's last byte and its end being counted here. Chain-blocks 3,
    /// chain-status 2, chain-tdh-lists 2, within
    /// [`Self::max_admitted_requests_per_peer`] in all.
    pub fn admitted_per_peer(&self, protocol: ChainProtocol) -> usize {
        let open = match protocol {
            ChainProtocol::Blocks => self.max_open_requests_per_peer,
            ChainProtocol::Status => self.max_open_status_per_peer,
            ChainProtocol::TdhLists => self.max_open_tdh_per_peer,
        };
        open.max(1).saturating_add(1)
    }

    /// The largest answer `protocol` carries: a full list of blocks with its
    /// frame, a status, or a list chunk.
    pub fn max_answer_bytes(&self, protocol: ChainProtocol) -> usize {
        match protocol {
            ChainProtocol::Blocks => self.max_answer_bytes + list_frame_bytes(self.max_answer_blocks),
            ChainProtocol::Status => self.max_status_bytes,
            ChainProtocol::TdhLists => self.max_tdh_answer_bytes,
        }
    }

    /// What a chain-tx message's list may hold.
    pub fn tx_list(&self) -> ListCaps {
        ListCaps {
            min_items: 1,
            max_items: self.max_tx_items,
            max_item_bytes: self.max_tx_bytes,
            max_bytes: self.max_tx_bytes,
        }
    }

    /// What a chain-blocks answer's list may hold: no block at all (the
    /// peer has none in the range), up to the cap, each within the block
    /// cap.
    pub fn answer_list(&self) -> ListCaps {
        ListCaps {
            min_items: 0,
            max_items: self.max_answer_blocks,
            max_item_bytes: self.max_block_bytes,
            max_bytes: self.max_answer_bytes,
        }
    }

    /// The gossip limits of `topic`. Chain-champion-keys has its own
    /// ([`Self::champion`]): a devnet's services send a burst of messages
    /// at each step, each given its verdict at once by the bridge.
    pub fn limits(&self, topic: ChainTopic) -> &TopicLimits {
        match topic {
            ChainTopic::Block => &self.block,
            ChainTopic::Tx => &self.tx,
            ChainTopic::TdhAttest | ChainTopic::EthAttest => &self.attest,
            ChainTopic::ChampionKeys => &self.champion,
        }
    }

    /// How long a message of `topic` waits for the engine's verdict.
    pub fn verdict_time(&self, topic: ChainTopic) -> Duration {
        match topic {
            ChainTopic::Block => self.block_verdict_time,
            ChainTopic::Tx | ChainTopic::ChampionKeys => self.tx_verdict_time,
            ChainTopic::TdhAttest | ChainTopic::EthAttest => self.attest_verdict_time,
        }
    }

    /// The topics this host subscribes to and takes a peer's subscription,
    /// message or control action on: every one but chain-tdh-attest on a
    /// host of a release before rc.24 ([`Self::carries_attests`], tests
    /// only), and chain-champion-keys only after [`Self::with_champion_keys`].
    pub(crate) fn carried(&self) -> impl Iterator<Item = ChainTopic> + '_ {
        ChainTopic::ALL.into_iter().filter(|t| match t {
            ChainTopic::ChampionKeys => self.carries_champion_keys,
            t => !t.is_attest() || self.carries_attests,
        })
    }

    /// The same config carrying chain-champion-keys: the
    /// application's queue grows by the topic's pending window
    /// ([`Self::champion`]).
    pub fn with_champion_keys(mut self) -> Self {
        if !self.carries_champion_keys {
            self.carries_champion_keys = true;
            self.message_buffer += self.champion.pending.total;
        }
        self
    }
}

/// The gossipsub topics of one chain: only these names, of this tag, are
/// the chain's. Every other chain name (another tag, another last
/// component) is no topic of this host's.
#[derive(Clone, Debug)]
pub struct ChainTopics {
    idents: [IdentTopic; ChainTopic::COUNT],
}

impl ChainTopics {
    /// The topics of the chain tagged `tag`.
    pub fn new(tag: &ChainTag) -> Self {
        Self { idents: ChainTopic::ALL.map(|t| IdentTopic::new(t.full_name(tag))) }
    }

    /// The gossipsub topic of `topic`.
    pub fn ident(&self, topic: ChainTopic) -> &IdentTopic {
        &self.idents[topic.index()]
    }

    /// The gossipsub hash of `topic`.
    pub fn hash(&self, topic: ChainTopic) -> TopicHash {
        self.idents[topic.index()].hash()
    }

    /// The message ID of `data` on `topic`: `keccak256(topic || data)[..20]`
    /// with the topic's full name, as on the daily topics.
    pub fn message_id(&self, topic: ChainTopic, data: &[u8]) -> MessageId {
        crate::message_id(self.idents[topic.index()].hash().as_str(), data)
    }

    /// Which chain topic a gossipsub hash names, if it is one of this
    /// chain's.
    pub fn topic_of(&self, hash: &TopicHash) -> Option<ChainTopic> {
        ChainTopic::ALL.into_iter().find(|t| self.idents[t.index()].hash() == *hash)
    }
}

/// What a list may hold ([`check_list`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListCaps {
    /// Items at least.
    pub min_items: usize,
    /// Items at most.
    pub max_items: usize,
    /// Bytes of one item at most.
    pub max_item_bytes: usize,
    /// Bytes of all items together at most, the frame not counted.
    pub max_bytes: usize,
}

/// Why a list's frame is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// The data ends inside the count or an item.
    Truncated,
    /// The count is outside the caps.
    Count(u32),
    /// An item is larger than one item may be.
    ItemTooLarge {
        /// Its place in the list, from 0.
        index: usize,
        /// Its length.
        len: usize,
    },
    /// The items together are larger than the cap.
    TooManyBytes,
    /// Bytes follow the last item.
    Trailing(usize),
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FrameError::Truncated => f.write_str("the list ends inside its count or an item"),
            FrameError::Count(n) => write!(f, "a list of {n} items is outside its caps"),
            FrameError::ItemTooLarge { index, len } => write!(f, "item {index} of {len} bytes is over its cap"),
            FrameError::TooManyBytes => f.write_str("the items together are over their cap"),
            FrameError::Trailing(n) => write!(f, "{n} bytes follow the last item"),
        }
    }
}

impl std::error::Error for FrameError {}

/// Read a 4-byte big-endian length at `at`.
fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let b = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Check a list's frame against `caps` without reading any item: its count,
/// each item's length, the items' total and no trailing bytes. Returns the
/// number of items.
pub fn check_list(data: &[u8], caps: ListCaps) -> Result<usize, FrameError> {
    let count = u32_at(data, 0).ok_or(FrameError::Truncated)?;
    let n = count as usize;
    if n < caps.min_items || n > caps.max_items {
        return Err(FrameError::Count(count));
    }
    let (mut at, mut total) = (4usize, 0usize);
    for index in 0..n {
        let len = u32_at(data, at).ok_or(FrameError::Truncated)? as usize;
        if len > caps.max_item_bytes {
            return Err(FrameError::ItemTooLarge { index, len });
        }
        total = total.saturating_add(len);
        if total > caps.max_bytes {
            return Err(FrameError::TooManyBytes);
        }
        at = at.saturating_add(4).saturating_add(len);
        if at > data.len() {
            return Err(FrameError::Truncated);
        }
    }
    match data.len() - at {
        0 => Ok(n),
        extra => Err(FrameError::Trailing(extra)),
    }
}

/// The items of a list whose frame [`check_list`] passed, in order. On
/// data it did not pass, the items up to the first frame error.
pub fn list_items(data: &[u8]) -> impl Iterator<Item = &[u8]> {
    let n = u32_at(data, 0).unwrap_or(0);
    let mut at = 4usize;
    (0..n).map_while(move |_| {
        let len = u32_at(data, at)? as usize;
        let start = at.checked_add(4)?;
        let item = data.get(start..start.checked_add(len)?)?;
        at = start + len;
        Some(item)
    })
}

/// A list of `items` in its frame.
pub fn encode_list<T: AsRef<[u8]>>(items: &[T]) -> Vec<u8> {
    let bytes: usize = items.iter().map(|i| i.as_ref().len()).sum();
    let mut out = Vec::with_capacity(list_frame_bytes(items.len()) + bytes);
    let count = u32::try_from(items.len()).expect("a list of at most u32::MAX items");
    out.extend_from_slice(&count.to_be_bytes());
    for item in items {
        let item = item.as_ref();
        let len = u32::try_from(item.len()).expect("an item of at most u32::MAX bytes");
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(item);
    }
    out
}

/// Check a chain-tdh-attest message's shape without reading its fields: the
/// version byte 1, and 211 bytes with hasItem 0 or 495 with hasItem 1. The
/// rest is the engine's to judge.
pub fn check_attest(data: &[u8]) -> Result<(), String> {
    let has_item = match data.len() {
        ATTEST_BYTES => 0,
        ATTEST_WITH_ITEM_BYTES => 1,
        n => return Err(format!("an attestation of {n} bytes, not {ATTEST_BYTES} or {ATTEST_WITH_ITEM_BYTES}")),
    };
    if data[0] != ATTEST_VERSION {
        return Err(format!("an attestation of version {}, not {ATTEST_VERSION}", data[0]));
    }
    if data[ATTEST_BYTES - 1] != has_item {
        return Err(format!("an attestation of {} bytes whose hasItem is {}", data.len(), data[ATTEST_BYTES - 1]));
    }
    Ok(())
}

/// The checks the host makes on a chain message before the engine sees it:
/// an empty message, one over its topic's cap, a chain-tx list whose frame
/// [`check_list`] refuses, or an attestation [`check_attest`] refuses, is
/// rejected. `None`: the engine judges it.
///
/// A chain-champion-keys message whose first byte [`check_champion_keys`]
/// doesn't know is Ignored, not rejected.
pub fn precheck(cfg: &ChainConfig, topic: ChainTopic, data: &[u8]) -> Option<Validation> {
    if data.is_empty() || data.len() > cfg.max_message_bytes(topic) {
        return Some(Validation::Reject);
    }
    match topic {
        ChainTopic::Block => None,
        ChainTopic::Tx => check_list(data, cfg.tx_list()).err().map(|_| Validation::Reject),
        ChainTopic::TdhAttest => check_attest(data).err().map(|_| Validation::Reject),
        ChainTopic::EthAttest => check_eth_attest(data).err().map(|_| Validation::Reject),
        ChainTopic::ChampionKeys => check_champion_keys(data).err().map(|_| Validation::Ignore),
    }
}

/// A chain-champion-keys message's form as the host checks it: its first
/// byte a message kind (1 to 11), a holder's record (0x80), a runner's
/// proposal (0x81) or an ask for messages by hash (0x82), the crate's list
/// (node's tests/champion_gate.rs).
///
/// From a peer, a first byte not on the list is Ignored ([`precheck`]):
/// it may be a kind a later version sends, and a Reject would lower the
/// score of an honest peer that forwards it. That Ignore is settled as
/// the engine's are, through the host's `settle_chain` Ignore arm, so on
/// this topic it costs the peer that sent it nothing.
///
/// What bounds such messages: the sender's rate and the topic's node-wide
/// limits on new messages are taken before the precheck (the gate's
/// `screen`), and nothing Ignored is forwarded. The rate is per budget
/// key: a peer, or every peer at one public address. One key may use the
/// topic's whole new-message rate while no other key sends, and its fair
/// share once others do, as with another champion's messages, which are
/// Accepted on their form.
///
/// A node's own message is still refused at publish (the host's
/// `chain_publish`): the host sends no first byte this list lacks.
pub fn check_champion_keys(data: &[u8]) -> Result<(), String> {
    match data.first() {
        Some(1..=11 | 0x80..=0x82) => Ok(()),
        Some(b) => Err(format!("a champion keys message whose first byte is {b:#04x}")),
        None => Err("an empty champion keys message".into()),
    }
}

/// A chain-eth-attest message's form as the host checks it: exactly
/// [`ETH_ATTEST_BYTES`], version 1, sourceClass 1 or 2.
pub fn check_eth_attest(data: &[u8]) -> Result<(), String> {
    if data.len() != ETH_ATTEST_BYTES {
        return Err(format!("an Ethereum head attestation of {} bytes, not {ETH_ATTEST_BYTES}", data.len()));
    }
    if data[0] != ETH_ATTEST_VERSION {
        return Err(format!("an Ethereum head attestation of version {}, not {ETH_ATTEST_VERSION}", data[0]));
    }
    match data[1 + 112 + 32 + 4] {
        1 | 2 => Ok(()),
        c => Err(format!("an Ethereum head attestation of source class {c}")),
    }
}

/// Check a chain answer before it is sent, or as it is received: within its
/// protocol's cap, and for chain-blocks a list within its caps. A list
/// chunk's own fields are the requester's to check, against its root.
pub fn check_answer(cfg: &ChainConfig, protocol: ChainProtocol, data: &[u8]) -> Result<(), String> {
    let max = cfg.max_answer_bytes(protocol);
    if data.len() > max {
        return Err(format!("a {protocol} answer of {} bytes is over its cap of {max}", data.len()));
    }
    match protocol {
        ChainProtocol::Blocks => {
            check_list(data, cfg.answer_list()).map(|_| ()).map_err(|e| format!("{protocol}: {e}"))
        }
        ChainProtocol::Status | ChainProtocol::TdhLists => Ok(()),
    }
}

/// The chain gossipsub's score parameters for `topic`, modelled on the
/// daily topics' ([`crate::scoring::topic_params`]): time in the mesh (P1)
/// and first deliveries of accepted messages (P2) count up to the topic
/// cap, a rejected message (P4) costs its relayer, and mesh delivery quotas
/// (P3, P3b) are off: a home over Tor may miss slots, and transaction lists
/// come only when someone sends one.
///
/// Chain-tx weighs a quarter: whether a transaction is valid mostly depends
/// on state, and a node of an older release may not read a newer list. The
/// engine rejects only what is invalid in every state (see
/// [`crate::HostHandle::chain_verdict`]), so a few rejects cost an honest
/// relayer little. The score is the chain gossipsub's own, apart from the
/// daily one.
///
/// Chain-tdh-attest weighs a quarter too, and only its rejects count: no
/// time in its mesh (P1) nor first delivery (P2) adds to a peer's score.
/// Releases before rc.25 never join the topic, so a peer that did would
/// otherwise score above one that can't, and be kept first in the other
/// topics' meshes. Mesh deliveries (P3, P3b) are off, as on every chain
/// topic: a small mesh, or none, costs no one.
///
/// Chain-champion-keys scores as the attestation topics: only
/// its rejects count.
pub fn topic_params(topic: ChainTopic) -> libp2p::gossipsub::TopicScoreParams {
    let daily = crate::scoring::topic_params();
    match topic {
        ChainTopic::Block => daily,
        ChainTopic::Tx => libp2p::gossipsub::TopicScoreParams { topic_weight: 0.25, ..daily },
        ChainTopic::TdhAttest | ChainTopic::EthAttest | ChainTopic::ChampionKeys => {
            libp2p::gossipsub::TopicScoreParams {
                topic_weight: 0.25,
                time_in_mesh_weight: 0.0,
                first_message_deliveries_weight: 0.0,
                ..daily
            }
        }
    }
}

/// The chain gossipsub's score parameters: its five topics, the application
/// score from the chain's own verdicts and loads, and the daily score's
/// other settings (IP colocation off, broken IWANT promises counted past a
/// threshold), but no cost for messages dropped from a peer's send queue.
pub fn score_params(topics: &ChainTopics) -> PeerScoreParams {
    PeerScoreParams {
        topics: ChainTopic::ALL.iter().map(|t| (topics.hash(*t), topic_params(*t))).collect(),
        topic_score_cap: crate::provisional::SCORE_TOPIC_CAP,
        app_specific_weight: 1.0,
        ip_colocation_factor_weight: 0.0,
        behaviour_penalty_weight: crate::provisional::SCORE_BEHAVIOUR_PENALTY_WEIGHT,
        behaviour_penalty_threshold: crate::provisional::SCORE_BEHAVIOUR_PENALTY_THRESHOLD,
        behaviour_penalty_decay: crate::provisional::SCORE_BEHAVIOUR_PENALTY_DECAY,
        retain_score: crate::provisional::SCORE_RETAIN_TIME,
        // A chain message dropped from a peer's queue waited for this
        // node's send budget: forwards give way to the node's own
        // publishes. That says nothing of the peer.
        slow_peer_weight: 0.0,
        ..PeerScoreParams::default()
    }
}

/// A chain gossip message the host received and holds for the engine's
/// verdict ([`crate::HostHandle::chain_verdict`]). Until the verdict, or
/// the topic's verdict time, the host neither forwards it nor forgets it.
#[derive(Clone, Debug)]
pub struct ChainMessage {
    /// Its topic.
    pub topic: ChainTopic,
    /// `keccak256(topic || data)[..20]`, the topic as its full name: the
    /// verdict names the message by it.
    pub id: MessageId,
    /// The peer that relayed it (not its author: gossip is unsigned).
    pub from: PeerId,
    /// Whether this host dialed `from`: one of its open connections to
    /// `from` is outbound.
    pub outbound: bool,
    /// A later copy of a chain-tx message for P61 6.5's hold clock only:
    /// its first copy came from a peer this host did not dial, and this one
    /// from a peer this host dialed (`outbound` is true). The first copy carries
    /// the verdict: the host waits for none for this one, and forwards and
    /// scores nothing by it. Gossipsub drops every later copy as a
    /// duplicate, so without it a transaction that first came in from a
    /// peer that dialed in would start no hold clock however many chosen
    /// peers sent it after. Never send a verdict for a hold-only message
    /// ([`crate::HostHandle::chain_verdict`]): it carries its first copy's
    /// ID, which the verdict would settle in that copy's place.
    pub hold_only: bool,
    /// When this host received it: milliseconds since 1970 on the system
    /// clock.
    pub received_ms: u64,
    /// The same moment on the monotonic clock.
    pub received: Instant,
    /// When its verdict is due: the topic's verdict time after `received`.
    /// Past it the message has counted as Ignore and a verdict changes
    /// nothing, so an engine that falls behind skips it unjudged.
    pub due: Instant,
    /// The payload: a Block v1, a list of pool items, or an attestation.
    pub data: Vec<u8>,
}

/// The system clock's milliseconds since 1970 at `at`, a moment that has
/// passed.
pub(crate) fn unix_ms_at(at: Instant) -> u64 {
    let ago = Instant::now().saturating_duration_since(at);
    let then = SystemTime::now().checked_sub(ago).unwrap_or(UNIX_EPOCH);
    then.duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Answers one inbound chain request; pass it to
/// [`crate::HostHandle::chain_respond`]. Dropping it refuses the request.
/// Until the answer is written (or the request fails) the request counts
/// against its peer's in-flight limit.
#[derive(Debug)]
pub struct ChainResponder {
    pub(crate) protocol: ChainProtocol,
    pub(crate) request_id: InboundRequestId,
    pub(crate) peer: PeerId,
    pub(crate) channel: ResponseChannel<Bytes>,
    pub(crate) admission: Option<Admission>,
}

/// A peer the chain's gossip has a connection to, as sync picks whom to
/// ask ([`crate::HostHandle::chain_peers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChainPeer {
    /// The peer.
    pub peer: PeerId,
    /// This host dialed one of its open connections to it.
    pub outbound: bool,
    /// It answers on an address that is no onion service: it listens in
    /// the open, as a rack does. Only a connection this host dialed shows
    /// where the peer listens.
    pub clearnet: bool,
}

/// An inbound chain request.
#[derive(Debug)]
pub struct ChainRequest {
    /// The requesting peer.
    pub peer: PeerId,
    /// Which chain protocol.
    pub protocol: ChainProtocol,
    /// The request payload, within the protocol's request cap.
    pub request: Vec<u8>,
    /// Where the answer goes.
    pub responder: ChainResponder,
}

/// What the host reports of the chain, on queues of its own, so a flood of
/// chain traffic can't fill the daily ones: chain messages for the engine's
/// verdict, chain requests, and vote pieces for the engine's verdict.
/// [`crate::Events::recv`] takes from them too until they are taken apart
/// with [`crate::Events::take_chain`].
#[derive(Debug)]
pub struct ChainEvents {
    pub(crate) messages: mpsc::Receiver<ChainMessage>,
    pub(crate) requests: mpsc::Receiver<ChainRequest>,
    pub(crate) votes: mpsc::Receiver<VotePiece>,
}

impl ChainEvents {
    /// The next chain event from either queue; `None` once the host has
    /// stopped and the queues are drained.
    pub async fn recv(&mut self) -> Option<Event> {
        tokio::select! {
            Some(m) = self.messages.recv() => Some(Event::ChainMessage(m)),
            Some(v) = self.votes.recv() => Some(Event::VotePiece(v)),
            Some(r) = self.requests.recv() => Some(Event::ChainRequest(r)),
            else => None,
        }
    }

    /// The next chain event already queued, without waiting.
    pub fn try_recv(&mut self) -> Result<Event, TryRecvError> {
        let m = match self.messages.try_recv() {
            Ok(m) => return Ok(Event::ChainMessage(m)),
            Err(e) => e,
        };
        let v = match self.votes.try_recv() {
            Ok(v) => return Ok(Event::VotePiece(v)),
            Err(e) => e,
        };
        match self.requests.try_recv() {
            Ok(r) => Ok(Event::ChainRequest(r)),
            Err(TryRecvError::Disconnected) if m == TryRecvError::Disconnected && v == TryRecvError::Disconnected => {
                Err(TryRecvError::Disconnected)
            }
            Err(_) => Err(TryRecvError::Empty),
        }
    }

    /// The three queues: chain messages, chain requests, vote pieces.
    pub fn into_parts(self) -> (mpsc::Receiver<ChainMessage>, mpsc::Receiver<ChainRequest>, mpsc::Receiver<VotePiece>) {
        (self.messages, self.requests, self.votes)
    }
}

/// A place in the application's chain message queue.
pub(crate) type ChainPlace = OwnedPermit<ChainMessage>;

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    /// A `chainActivationId` for the tests: bytes 0x00, 0x11, ..., 0xff,
    /// then zeros.
    fn activation_id() -> [u8; 32] {
        let mut id = [0u8; 32];
        for (i, b) in id.iter_mut().take(16).enumerate() {
            *b = (i as u8) * 0x11;
        }
        id
    }

    /// P61 3.5: the tag is the first 8 bytes of `chainActivationId` as 16
    /// lower-case hex digits, and the six names sit under it.
    #[test]
    fn p61_3_5_names_carry_the_first_eight_bytes_of_the_activation_id() {
        let tag = ChainTag::of_activation_id(&activation_id());
        assert_eq!(tag.to_string(), "0011223344556677");
        let topics: Vec<String> = ChainTopic::ALL.iter().map(|t| t.full_name(&tag)).collect();
        assert_eq!(
            topics,
            [
                "/6529/validator/1/0011223344556677/chain-block",
                "/6529/validator/1/0011223344556677/chain-tx",
                "/6529/validator/1/0011223344556677/chain-tdh-attest",
                "/6529/validator/1/0011223344556677/chain-eth-attest",
                "/6529/validator/1/0011223344556677/chain-champion-keys"
            ]
        );
        assert_eq!(ChainTopic::ALL.map(|t| t.index()), [0, 1, 2, 3, 4]);
        assert_eq!(ChainTopic::TdhAttest.to_string(), "chain-tdh-attest");
        let protocols: Vec<String> = ChainProtocol::ALL.iter().map(|p| p.full_name(&tag)).collect();
        assert_eq!(
            protocols,
            [
                "/6529/validator/1/0011223344556677/chain-blocks",
                "/6529/validator/1/0011223344556677/chain-status",
                "/6529/validator/1/0011223344556677/chain-tdh-lists"
            ]
        );
        assert_eq!(ChainProtocol::Status.stream_protocol(&tag).as_ref(), protocols[1]);
        // Upper-case input bytes print lower-case.
        assert_eq!(ChainTag([0xAB, 0xCD, 0xEF, 0, 0, 0, 0, 1]).to_string(), "abcdef0000000001");
    }

    /// P61 3.5: another tag (other genesis files), or a daily name, is no
    /// topic of this chain's.
    #[test]
    fn only_this_tags_names_are_this_chains_topics() {
        let tag = ChainTag::of_activation_id(&activation_id());
        let ours = ChainTopics::new(&tag);
        for t in ChainTopic::ALL {
            assert_eq!(ours.topic_of(&ours.hash(t)), Some(t));
        }
        // Any one bit of the tag changes every name.
        for byte in 0..8 {
            let mut other = tag;
            other.0[byte] ^= 1;
            let theirs = ChainTopics::new(&other);
            for t in ChainTopic::ALL {
                assert_eq!(ours.topic_of(&theirs.hash(t)), None, "{t} under {other}");
            }
        }
        // A daily topic, and the daily names under the chain's tag.
        let daily = crate::topics::Topics::new(&crate::provisional::network_id());
        for t in crate::Topic::ALL {
            assert_eq!(ours.topic_of(&daily.hash(t)), None);
            assert_eq!(ours.topic_of(&TopicHash::from_raw(format!("/6529/validator/1/{tag}/{}", t.name()))), None);
        }
        // The vote protocol's name, and the padded block message's, are no
        // gossip topic.
        assert_eq!(ours.topic_of(&TopicHash::from_raw(format!("/6529/validator/1/{tag}/chain-votes"))), None);
        assert_eq!(ours.topic_of(&TopicHash::from_raw(format!("/6529/validator/1/{tag}/chain-home-block"))), None);
        assert_eq!(home_block_protocol(&tag).as_ref(), "/6529/validator/1/0011223344556677/chain-home-block");
        // Message IDs: the same bytes on two topics are two messages.
        let ids: HashSet<MessageId> = ChainTopic::ALL.iter().map(|t| ours.message_id(*t, b"x")).collect();
        assert_eq!(ids.len(), ChainTopic::COUNT);
        assert_eq!(
            ours.message_id(ChainTopic::Block, b"x"),
            crate::message_id("/6529/validator/1/0011223344556677/chain-block", b"x")
        );
        // An attestation under another chain's tag, or one under the daily
        // network's name, is none of this chain's.
        let mut other = tag;
        other.0[7] ^= 0x80;
        let attest = ChainTopic::TdhAttest;
        assert_eq!(ours.topic_of(&ChainTopics::new(&other).hash(attest)), None);
        let network = crate::topics::network_tag(&crate::provisional::network_id());
        let daily_name = format!("/6529/validator/1/{network}/{}", attest.name());
        assert_eq!(ours.topic_of(&TopicHash::from_raw(daily_name)), None);
        assert_eq!(ours.topic_of(&ours.hash(attest)), Some(attest));
    }

    /// The agreed static caps: P61 3.2's rule version 1 values plus the
    /// frame.
    #[test]
    fn the_caps_are_rule_version_ones_plus_the_frame() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        assert_eq!(c.max_message_bytes(ChainTopic::Block), 16_384);
        // 64 items of 16,384 bytes in all, with a count and 64 lengths.
        assert_eq!(c.max_message_bytes(ChainTopic::Tx), 16_384 + 4 + 64 * 4);
        assert_eq!(c.max_answer_bytes(ChainProtocol::Blocks), 1024 * 1024 + 4 + 64 * 4);
        assert_eq!(c.max_answer_bytes(ChainProtocol::Status), 255);
        assert_eq!(c.max_request_bytes(ChainProtocol::Status), 255);
        assert_eq!(c.max_message_bytes(ChainTopic::TdhAttest), 512);
        assert_eq!(c.verdict_time(ChainTopic::Block), Duration::from_secs(2));
        assert_eq!(c.verdict_time(ChainTopic::Tx), Duration::from_secs(1));
        assert_eq!(c.verdict_time(ChainTopic::TdhAttest), Duration::from_secs(25));
        // Under the message cache by five heartbeats.
        assert!(c.verdict_time(ChainTopic::TdhAttest) + Duration::from_secs(5) <= crate::provisional::MCACHE_WINDOW);
        // Every pending message of a carried topic has a place in the
        // application's queue, with chain-champion-keys or without.
        let windows = |c: &ChainConfig| -> usize { c.carried().map(|t| c.limits(t).pending.total).sum() };
        assert_eq!(c.message_buffer, windows(&c));
        assert!(c.carried().eq(ChainTopic::CARRIED), "chain-champion-keys off by default");
        let devnet = c.clone().with_champion_keys();
        assert!(devnet.carried().any(|t| t == ChainTopic::ChampionKeys));
        assert_eq!(devnet.message_buffer, windows(&devnet));
        assert_eq!(devnet.clone().with_champion_keys().message_buffer, devnet.message_buffer, "once");
        // The attestations' window is the engine's inbox (4,096); one peer's
        // part is within the inbox's for a peer (1,024), and a whole
        // roster's attestations (13,796) fit one peer's burst.
        assert_eq!(c.attest.pending.total, 4_096);
        assert!(c.attest.pending.per_key <= 1_024);
        assert!(c.attest.burst >= 13_796 && c.attest.new_burst >= 13_796);
        assert!(c.attest.pending.total_bytes >= c.attest.pending.total * ATTEST_WITH_ITEM_BYTES);
        // An honest relayer's forwards stay within a receiver's rate.
        assert!(MAX_FORWARDED_LISTS_PER_SEC < c.tx.per_sec);
        assert!(MAX_FORWARDED_ATTESTS_PER_SEC < c.attest.per_sec);
        assert!(MAX_FORWARDED_ATTESTS_PER_SEC <= c.attest.slow_start_burst);
        assert!(MAX_FORWARDED_ATTESTS_BURST < c.attest.slow_start_burst);
        assert!(MAX_FORWARDED_CHAMPION_PER_SEC < c.champion.per_sec);
        assert!(MAX_FORWARDED_CHAMPION_BURST < c.champion.slow_start_burst);
        // The window's parts fit in it.
        for t in ChainTopic::ALL {
            let w = c.limits(t).pending;
            assert!(w.per_unproven_key <= w.per_key && w.unproven <= w.total && w.inbound < w.total, "{t}");
        }
        assert_eq!(c.gossip_protocol(), "/6529/validator/1/0000000000000000/chain-gossip/1.2");
        assert_eq!(
            wave_relays_key(&ChainTag([0x0a, 0x0b, 0, 0, 0, 0, 0, 1])),
            b"/6529/validator/1/0a0b000000000001/wave/relays".to_vec()
        );
        assert_eq!(c.budget.bytes_per_sec(), crate::chain::budget::HOME_ONION_BYTES_PER_SEC);
        // Each topic's cap fits gossipsub's whole-RPC limit.
        for t in ChainTopic::ALL {
            assert!(c.max_message_bytes(t) + 1024 < crate::provisional::MAX_TRANSMIT_SIZE, "{t}");
        }
    }

    fn items(n: usize, len: usize) -> Vec<Vec<u8>> {
        (0..n).map(|i| vec![i as u8; len]).collect()
    }

    /// The chain-tx list: at most 64 items and 16,384 bytes of them, at the
    /// limit and one over.
    #[test]
    fn a_tx_list_at_its_caps_and_one_over() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        // 64 items of 256 bytes: 16,384 bytes, the largest message.
        let full = encode_list(&items(64, 256));
        assert_eq!(full.len(), c.max_message_bytes(ChainTopic::Tx));
        assert_eq!(check_list(&full, c.tx_list()), Ok(64));
        assert_eq!(precheck(&c, ChainTopic::Tx, &full), None);
        // 65 items, however small.
        let many = encode_list(&items(65, 1));
        assert_eq!(check_list(&many, c.tx_list()), Err(FrameError::Count(65)));
        assert_eq!(precheck(&c, ChainTopic::Tx, &many), Some(Validation::Reject));
        // 16,385 bytes in one item, or across two.
        let one = encode_list(&[vec![7u8; 16_384]]);
        assert_eq!(precheck(&c, ChainTopic::Tx, &one), None);
        let one_over = encode_list(&[vec![7u8; 16_385]]);
        assert_eq!(check_list(&one_over, c.tx_list()), Err(FrameError::ItemTooLarge { index: 0, len: 16_385 }));
        assert_eq!(precheck(&c, ChainTopic::Tx, &one_over), Some(Validation::Reject));
        let two_over = encode_list(&[vec![7u8; 16_000], vec![8u8; 385]]);
        assert_eq!(check_list(&two_over, c.tx_list()), Err(FrameError::TooManyBytes));
        // No item at all.
        assert_eq!(check_list(&encode_list::<Vec<u8>>(&[]), c.tx_list()), Err(FrameError::Count(0)));
        // A frame cut short, or with bytes after it.
        assert_eq!(check_list(&full[..full.len() - 1], c.tx_list()), Err(FrameError::Truncated));
        assert_eq!(check_list(&[0, 0, 0], c.tx_list()), Err(FrameError::Truncated));
        let mut trailing = full.clone();
        trailing.push(0);
        assert_eq!(check_list(&trailing, c.tx_list()), Err(FrameError::Trailing(1)));
        // A length that runs past the end, the largest a u32 holds.
        let mut huge = vec![0, 0, 0, 1];
        huge.extend_from_slice(&u32::MAX.to_be_bytes());
        let caps = ListCaps { min_items: 0, max_items: 1, max_item_bytes: usize::MAX, max_bytes: usize::MAX };
        assert_eq!(check_list(&huge, caps), Err(FrameError::Truncated));
        // The items read back in order.
        let back: Vec<&[u8]> = list_items(&full).collect();
        assert_eq!(back.len(), 64);
        assert!(back.iter().enumerate().all(|(i, item)| item.len() == 256 && item[0] == i as u8));
    }

    /// The chain-block cap: 16,384 bytes, one over rejected; an empty
    /// message rejected. A block's bytes are the engine's: the host reads
    /// no frame in them.
    #[test]
    fn a_block_at_its_cap_and_one_over() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        assert_eq!(precheck(&c, ChainTopic::Block, &vec![0xAB; 16_384]), None);
        assert_eq!(precheck(&c, ChainTopic::Block, &vec![0xAB; 16_385]), Some(Validation::Reject));
        assert_eq!(precheck(&c, ChainTopic::Block, &[]), Some(Validation::Reject));
        assert_eq!(precheck(&c, ChainTopic::Tx, &[]), Some(Validation::Reject));
        assert_eq!(precheck(&c, ChainTopic::Block, &[0]), None);
    }

    /// An attestation of `len` bytes, version `version`, its hasItem byte
    /// as its length says.
    fn attestation(len: usize, version: u8) -> Vec<u8> {
        let mut a = vec![0x5A; len];
        a[0] = version;
        if len >= ATTEST_BYTES {
            a[ATTEST_BYTES - 1] = u8::from(len > ATTEST_BYTES);
        }
        a
    }

    /// Chain-tdh-attest at the gate: 211 bytes with hasItem 0, or 495 with
    /// hasItem 1, of version 1, go to the engine; any other length, another
    /// version, or a hasItem its length doesn't agree with, is rejected
    /// before it. Over the 512-byte cap too.
    #[test]
    fn an_attestation_is_211_or_495_bytes_of_version_1() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let t = ChainTopic::TdhAttest;
        for len in [211, 495] {
            assert_eq!(precheck(&c, t, &attestation(len, 1)), None, "{len}");
            assert_eq!(check_attest(&attestation(len, 1)), Ok(()));
            assert_eq!(precheck(&c, t, &attestation(len, 0)), Some(Validation::Reject), "version 0, {len}");
            assert_eq!(precheck(&c, t, &attestation(len, 2)), Some(Validation::Reject), "version 2, {len}");
        }
        for len in [1, 210, 212, 494, 496, 512] {
            assert_eq!(precheck(&c, t, &attestation(len, 1)), Some(Validation::Reject), "{len}");
        }
        assert_eq!(precheck(&c, t, &attestation(513, 1)), Some(Validation::Reject));
        assert_eq!(precheck(&c, t, &[]), Some(Validation::Reject));
        // hasItem against the length.
        let mut short = attestation(211, 1);
        short[210] = 1;
        assert_eq!(precheck(&c, t, &short), Some(Validation::Reject));
        let mut long = attestation(495, 1);
        long[210] = 0;
        assert_eq!(precheck(&c, t, &long), Some(Validation::Reject));
        assert!(check_attest(&long).unwrap_err().contains("hasItem"));
        // A 211-byte message is no list: on chain-tx it is rejected.
        assert_eq!(precheck(&c, ChainTopic::Tx, &attestation(211, 1)), Some(Validation::Reject));
    }

    /// Rule version 13's chain-eth-attest: 278 bytes of version 1 with
    /// sourceClass 1 or 2, under a 288-byte gate; the TDH forms are refused
    /// there and it is refused on chain-tdh-attest.
    #[test]
    fn an_eth_head_attestation_is_278_bytes_of_version_1() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let t = ChainTopic::EthAttest;
        assert_eq!((t.name(), t.is_attest(), ChainTopic::TdhAttest.is_attest()), ("chain-eth-attest", true, true));
        assert!(!ChainTopic::Block.is_attest() && !ChainTopic::Tx.is_attest());
        assert_eq!((c.max_message_bytes(t), c.verdict_time(t)), (288, c.verdict_time(ChainTopic::TdhAttest)));
        let eth = |len: usize, version: u8, class: u8| {
            let mut a = vec![0x5A; len];
            a[0] = version;
            if len > 149 {
                a[149] = class;
            }
            a
        };
        for class in [1, 2] {
            assert_eq!(precheck(&c, t, &eth(278, 1, class)), None, "class {class}");
            assert_eq!(check_eth_attest(&eth(278, 1, class)), Ok(()));
        }
        for (bad, why) in [
            (eth(278, 0, 1), "version 0"),
            (eth(278, 2, 1), "version 2"),
            (eth(278, 1, 0), "class 0"),
            (eth(278, 1, 3), "class 3"),
            (eth(277, 1, 1), "277 bytes"),
            (eth(279, 1, 1), "279 bytes"),
            (eth(288, 1, 1), "288 bytes"),
            (eth(289, 1, 1), "over the gate"),
            (attestation(211, 1), "a TDH attestation"),
            (attestation(495, 1), "a TDH attestation with its item"),
            (Vec::new(), "empty"),
        ] {
            assert_eq!(precheck(&c, t, &bad), Some(Validation::Reject), "{why}");
        }
        assert_eq!(precheck(&c, ChainTopic::TdhAttest, &eth(278, 1, 1)), Some(Validation::Reject));
    }

    /// A devnet's chain-champion-keys: a message kind, a record or a
    /// proposal by its first byte, up to 63,669 bytes; not an attestation topic,
    /// with chain-tx's verdict time and limits of its own, sized from a
    /// 128-seat committee's messages a wait, no peer proven on it. Another
    /// first byte is Ignored; an empty message or one over the cap is
    /// rejected.
    #[test]
    fn a_champion_keys_message_opens_with_its_kind() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let t = ChainTopic::ChampionKeys;
        assert_eq!((t.name(), t.is_attest()), ("chain-champion-keys", false));
        assert_eq!((c.max_message_bytes(t), c.verdict_time(t)), (63_669, c.verdict_time(ChainTopic::Tx)));
        let l = c.limits(t);
        assert_eq!(l, &c.champion);
        // 128 seats, 11 kinds each, in a wait of 20 s: one key's and all
        // keys' rate and burst.
        assert!(l.per_sec * 20 >= 128 * 11 && l.burst >= 128 * 11);
        assert!(l.new_per_sec * 20 >= 128 * 11 && l.new_burst >= 128 * 11);
        assert_eq!((l.slow_start_burst, l.unproven_per_sec, l.unproven_burst), (l.burst, l.new_per_sec, l.new_burst));
        assert_eq!(l.pending.per_unproven_key, l.pending.per_key);
        // A 128-seat round 2 step (an envelope of 151 bytes, a body of 100
        // and 50 a piece) within one byte burst.
        assert!(128 * (151 + 100 + 128 * 50) <= l.byte_burst);
        assert!(l.new_per_sec < c.tx.new_per_sec && l.bytes_per_sec < c.tx.bytes_per_sec);
        let msg = |first: u8, len: usize| {
            let mut m = vec![0x5A; len];
            m[0] = first;
            m
        };
        for first in [1, 2, 5, 9, 10, 11, 0x80, 0x81, 0x82] {
            assert_eq!(precheck(&c, t, &msg(first, 225)), None, "{first:#04x}");
        }
        assert_eq!(precheck(&c, t, &msg(2, MAX_CHAMPION_KEYS_BYTES)), None);
        for first in [0, 12, 0x7F, 0x83, 0xFF] {
            assert_eq!(precheck(&c, t, &msg(first, 225)), Some(Validation::Ignore), "{first:#04x}");
        }
        for (bad, why) in [(msg(2, MAX_CHAMPION_KEYS_BYTES + 1), "over the gate"), (Vec::new(), "empty")] {
            assert_eq!(precheck(&c, t, &bad), Some(Validation::Reject), "{why}");
        }
    }

    /// Only the champion topic Ignores a first byte the host doesn't know.
    /// The same bytes, and a malformed message, on every other topic that
    /// checks a form are rejected as before, and an empty message on any.
    #[test]
    fn only_the_champion_topic_ignores_a_first_byte_it_does_not_know() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let mut unknown = vec![0x5A; 225];
        unknown[0] = 12;
        assert_eq!(precheck(&c, ChainTopic::ChampionKeys, &unknown), Some(Validation::Ignore));
        for t in [ChainTopic::TdhAttest, ChainTopic::EthAttest] {
            assert_eq!(precheck(&c, t, &unknown), Some(Validation::Reject), "{}", t.name());
        }
        assert_eq!(precheck(&c, ChainTopic::Tx, &encode_list(&items(65, 1))), Some(Validation::Reject), "65 items");
        for t in ChainTopic::ALL {
            assert_eq!(precheck(&c, t, &[]), Some(Validation::Reject), "{} empty", t.name());
        }
    }

    /// Only chain-status's answers are short, and a short protocol's answer
    /// cap is within the short answers' size.
    #[test]
    fn only_status_answers_are_short_and_within_the_short_size() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let short: Vec<_> = ChainProtocol::ALL.into_iter().filter(|p| p.short_answers()).collect();
        assert_eq!(short, [ChainProtocol::Status]);
        for p in short {
            assert!(c.max_answer_bytes(p) <= SHORT_ANSWER_BYTES, "{p}");
        }
    }

    /// The chain-blocks answer: 64 blocks and 1 MiB of them, each within
    /// the block cap; an empty list is an answer. The status answer: 255
    /// bytes.
    #[test]
    fn answers_at_their_caps_and_one_over() {
        let c = ChainConfig::new(ChainTag([0; 8]), ChainBudget::home_onion());
        let full = encode_list(&items(64, 16_384));
        assert_eq!(full.len(), c.max_answer_bytes(ChainProtocol::Blocks));
        assert_eq!(check_answer(&c, ChainProtocol::Blocks, &full), Ok(()));
        assert!(check_answer(&c, ChainProtocol::Blocks, &encode_list(&items(65, 1))).is_err());
        assert!(check_answer(&c, ChainProtocol::Blocks, &encode_list(&[vec![0u8; 16_385]])).is_err());
        assert_eq!(check_answer(&c, ChainProtocol::Blocks, &encode_list::<Vec<u8>>(&[])), Ok(()));
        let mut over = full.clone();
        over.push(0);
        assert!(check_answer(&c, ChainProtocol::Blocks, &over).unwrap_err().contains("over its cap"));
        assert_eq!(check_answer(&c, ChainProtocol::Status, &[1u8; 255]), Ok(()));
        assert!(check_answer(&c, ChainProtocol::Status, &[1u8; 256]).is_err());
    }

    /// P61 3.5's chain-tdh-lists: its name under the chain's tag, a 41-byte
    /// request, and an answer of at most 22,371 bytes, the 0x00 byte among
    /// them; not short, so it takes a turn behind the peer's chain-blocks
    /// answers; one request open a peer.
    #[test]
    fn tdh_lists_name_caps_and_turn() {
        let c = ChainConfig::new(ChainTag([0xAB; 8]), ChainBudget::home_onion());
        let p = ChainProtocol::TdhLists;
        assert_eq!(p.full_name(&c.tag), "/6529/validator/1/abababababababab/chain-tdh-lists");
        assert!(ChainProtocol::ALL.contains(&p));
        assert_eq!(c.max_request_bytes(p), 41);
        assert_eq!(c.max_answer_bytes(p), 22_371);
        assert_eq!(check_answer(&c, p, &[0x00]), Ok(()));
        assert_eq!(check_answer(&c, p, &vec![1u8; 22_371]), Ok(()));
        assert!(check_answer(&c, p, &vec![1u8; 22_372]).unwrap_err().contains("over its cap"));
        assert!(!p.short_answers());
        assert_eq!(c.max_open_tdh_per_peer, 1);
        assert_eq!(c.max_admitted_requests_per_peer, 2 + 1 + 1 + 3);
        let each: Vec<usize> = ChainProtocol::ALL.iter().map(|p| c.admitted_per_peer(*p)).collect();
        assert_eq!(each, [3, 2, 2], "one more of each than a peer keeps open");
        assert_eq!(ChainProtocol::ALL.map(|p| p.index()), [0, 1, 2]);
    }

    /// The mesh follows the budget: D_high is the copies of a full block it
    /// sends within 3.5 s, from 4 to 12, and the rest follow D_high within
    /// gossipsub's rules, so the heartbeat never takes the mesh past it.
    #[test]
    fn the_mesh_follows_the_budget() {
        let mesh = |b: ChainBudget| ChainMesh::for_budget(&b);
        assert_eq!(mesh(ChainBudget::home_onion()), ChainMesh { n_low: 2, n: 3, n_high: 4, outbound_min: 1 });
        assert_eq!(mesh(ChainBudget::home_session()), ChainMesh { n_low: 2, n: 3, n_high: 4, outbound_min: 1 });
        assert_eq!(mesh(ChainBudget::rack()), ChainMesh { n_low: 5, n: 6, n_high: 12, outbound_min: 2 });
        // A rack's mesh, derived from its budget at the floor and above
        // (P53 8.7): the floor sends about 3,550 full copies in 3.5 s, so the
        // top is the clamp, 12.
        for uplink in [None, Some(25_000_000), Some(125_000_000), Some(1_250_000_000)] {
            let m = mesh(ChainBudget::rack_for_uplink(uplink));
            assert_eq!(m, ChainMesh { n_low: 5, n: 6, n_high: 12, outbound_min: 2 }, "{uplink:?}");
        }
        let copy = crate::behaviour::encoded_message_len(MAX_BLOCK_BYTES, 64) as f64;
        assert!(RACK_FLOOR_BYTES_PER_SEC as f64 * BLOCK_TO_MESH_TIME.as_secs_f64() / copy > 1_700.0);
        // A full block's copies to the onion host's whole mesh fit 3.5 s.
        let onion = mesh(ChainBudget::home_onion()).n_high as f64 * copy / HOME_ONION_BYTES_PER_SEC as f64;
        assert!(onion <= BLOCK_TO_MESH_TIME.as_secs_f64(), "{onion} s");
        for high in ChainMesh::MIN_HIGH..=ChainMesh::MAX_HIGH {
            let m = ChainMesh::with_high(high);
            assert!(m.n_low < m.n && m.n + m.outbound_min <= m.n_high, "{m:?}");
            assert!(m.outbound_min <= m.n_low && 2 * m.outbound_min <= m.n, "{m:?}");
            let built = libp2p::gossipsub::ConfigBuilder::default()
                .mesh_n_low(m.n_low)
                .mesh_n(m.n)
                .mesh_n_high(m.n_high)
                .mesh_outbound_min(m.outbound_min)
                .build();
            assert!(built.is_ok(), "{m:?}");
        }
        let p = ChainMesh::publish_only();
        assert_eq!(p.n, PUBLISH_FANOUT);
    }

    /// The chain gossipsub's score parameters are valid, hold the chain's
    /// five topics only, and weigh chain-tx and the attestation topics a quarter.
    /// No chain topic asks for mesh deliveries, and chain-tdh-attest gives
    /// nothing for time in its mesh or for deliveries: a peer of a release
    /// without the topic scores no lower than one with it.
    #[test]
    fn score_parameters_validate() {
        let topics = ChainTopics::new(&ChainTag([3; 8]));
        let params = score_params(&topics);
        params.validate().unwrap();
        assert_eq!(params.topics.len(), 5);
        for t in ChainTopic::ALL {
            let p = topic_params(t);
            p.validate().unwrap();
            assert_eq!((p.mesh_message_deliveries_weight, p.mesh_failure_penalty_weight), (0.0, 0.0), "{t}");
            assert!(p.invalid_message_deliveries_weight < 0.0, "{t}: a reject costs");
            assert_eq!(params.topics.get(&topics.hash(t)).map(|q| q.topic_weight), Some(p.topic_weight), "{t}");
        }
        assert_eq!(topic_params(ChainTopic::Block).topic_weight, 1.0);
        assert_eq!(topic_params(ChainTopic::Tx).topic_weight, 0.25);
        let attest = topic_params(ChainTopic::TdhAttest);
        assert_eq!(attest.topic_weight, 0.25);
        assert_eq!((attest.time_in_mesh_weight, attest.first_message_deliveries_weight), (0.0, 0.0));
        // A forward dropped for its wait costs its peer nothing.
        assert_eq!(params.slow_peer_weight, 0.0);
    }
}
