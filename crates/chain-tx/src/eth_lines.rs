//! The listed contracts on the Ethereum input, which open at rule version 18
//! (P61 1.24, "Listed contracts on the Ethereum input"): a
//! release lists an Ethereum contract as a **line** (`ethLine.<i>`), a proof of
//! its code makes it live, and the events of live lines are delivered under the
//! head attestation that rule version 13 already commits, in SYSTEM's item
//! 0x0005 ETH_EVENTS.
//!
//! - **The switch**: `Rules::eth_lines`, maxEthLines in force. The section
//!   adds no operation, so `open` adds nothing to a definition; the row
//!   that opens it lists `params::KEYS_ETHLINES` in its `keys_added` and
//!   `entry_params` as its entry, and its `define` may call `open` beside
//!   the others for symmetry. It needs the Ethereum input (rule version
//!   13): a rule set with the switch on and without `Rules::eth_input` is
//!   invalid (`Rules::faults`). The outbox and the bridge need it; it needs
//!   neither of them (its role-4 and role-5 events go to no handler where
//!   the bridge is off).
//! - **The keys**: maxEthLines (0x120A), ethLineProofMs (0x120B) and
//!   ethLine.1 to ethLine.32 (0x1221-0x1240), and the entry also sets rule
//!   version 13's ethAttestWindow (0x1210) to 1.
//!
//! ```text
//! ethLine.<i> = EthLineParam(address account, bytes32 codeHash, uint8 role, uint8 rank,
//!               uint8 share, uint64 lastBlock)                               63 bytes
//! eventLeaf   = H("6529.EthEvent.v1", uint16 line, bytes32 account word, uint64 blockNumber,
//!                 uint32 logIndex, bytes32 keccak256(CE(list<bytes32> topics)),
//!                 uint32 dataLength, bytes32 keccak256(data))
//! link(n + 1) = NO_EVENTS;  link(i) = H("6529.EthEventLink.v1", bytes32 eventLeaf(i), bytes32 link(i + 1))
//! eventsRoot  = link(1)
//! SystemItem 0x0005 ETH_EVENTS = (uint64 number, uint32 first, list<EthEvent> events (1 to 64), bytes32 rest)
//! EthEvent    = (uint16 line, uint64 blockNumber, uint32 logIndex, list<bytes32> topics (1 to 4),
//!                uint32 dataLength, bytes data (at most 160))
//! ```

use crate::codes::{self, Reject};
use crate::eth_input::no_events;
use crate::hash::{address_word, keccak256, Abi, B32, ZERO32};
use crate::params::{self, Param, ETH_LINES, ETH_LINE_BASE, KEYS_ETHLINES};
use crate::rules::Rules;
use crate::schema::Reader;
use crate::versions::Definition;

/// The section adds no operation: `open` adds nothing, and the switch is
/// maxEthLines in force (`Rules::eth_lines`). Calling it twice changes
/// nothing.
pub fn open(_d: &mut Definition) {}

/// The entry's values for the section's own integer keys, and rule
/// version 13's ethAttestWindow, keys ascending; each ethLine.<i> is 63
/// zero bytes, unset.
pub const ENTRY: [(u16, u128); 3] = [
    (params::MAX_ETH_LINES, ETH_LINES as u128),
    (params::ETH_LINE_PROOF_MS, 3_600_000),
    (params::ETH_ATTEST_WINDOW, 1),
];

/// The row's entry params (3.3), keys ascending: maxEthLines,
/// ethLineProofMs, ethAttestWindow (rule version 13's key, set to 1) and
/// the 32 lines unset.
pub fn entry_params() -> Vec<Param> {
    let mut out: Vec<Param> = ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = params::key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect();
    out.extend((1..=ETH_LINES).map(|i| (ETH_LINE_BASE + i, vec![0u8; EthLineParam::LEN])));
    debug_assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
    out
}

/// The keys the entry sets that the row registers: `KEYS_ETHLINES` (the
/// entry also sets ethAttestWindow, rule version 13's).
pub fn keys_added() -> &'static [u16] {
    &KEYS_ETHLINES
}

/// Puts the entry's values in force on `r` in place: for tests before a
/// row registers the keys (`Rules::eth_lines_preview`).
pub fn set_entry_values(r: &mut Rules) {
    r.max_eth_lines = ETH_LINES;
    r.eth_line_proof_ms = 3_600_000;
    r.eth_attest_window = 1;
    r.eth_line_params = [EthLineParam::ZERO; 32];
}

// ------------------------------------------------------------ the key

/// `ethLine.<i>`'s value: a listed contract, its pinned code hash, its
/// role, the catalogue's rank and share (read by no rule of rule version
/// 18), and `lastBlock`, zero while the line has no end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct EthLineParam {
    pub account: [u8; 20],
    pub code_hash: B32,
    pub role: u8,
    pub rank: u8,
    pub share: u8,
    pub last_block: u64,
}

impl EthLineParam {
    /// Its CE length.
    pub const LEN: usize = 63;
    /// 63 zero bytes: the line is not set.
    pub const ZERO: EthLineParam =
        EthLineParam { account: [0; 20], code_hash: ZERO32, role: 0, rank: 0, share: 0, last_block: 0 };

    /// Its CE.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[..20].copy_from_slice(&self.account);
        out[20..52].copy_from_slice(&self.code_hash);
        out[52] = self.role;
        out[53] = self.rank;
        out[54] = self.share;
        out[55..].copy_from_slice(&self.last_block.to_be_bytes());
        out
    }

    /// From exactly 63 bytes.
    pub fn decode(b: &[u8]) -> Option<EthLineParam> {
        if b.len() != Self::LEN {
            return None;
        }
        Some(EthLineParam {
            account: b[..20].try_into().ok()?,
            code_hash: b[20..52].try_into().ok()?,
            role: b[52],
            rank: b[53],
            share: b[54],
            last_block: u64::from_be_bytes(b[55..].try_into().ok()?),
        })
    }

    /// Whether the line is set: any byte not zero (P61's "a key being
    /// set when its value is not all zero bytes").
    pub fn is_set(&self) -> bool {
        *self != Self::ZERO
    }

    /// 3.2's rule (1) on a set line: a non-zero account and codeHash, a
    /// role of 4, 5 or 6, a rank from 1 to 9 and a share of at least 1.
    pub fn valid(&self) -> bool {
        self.valid_for(false)
    }

    /// NF6.5 adds the two mirror lines only where the schedule allows them.
    pub(crate) fn valid_for(&self, mirrors: bool) -> bool {
        if self.account == [0; 20] || self.code_hash == ZERO32 {
            return false;
        }
        if self.role == EthLineRole::NFT_MIRROR {
            return mirrors && self.rank == 3 && self.share == 1;
        }
        EthLineRole::opened(self.role) && (1..=9).contains(&self.rank) && self.share >= 1
    }
}

// ------------------------------------------------------------ roles

/// A line's role, the enumeration's one home (9.1 rule 6; the spec's
/// "ethLineRole" registry space): which handler receives the line's events.
/// Named apart from a signature's roles.
#[derive(Clone, Copy, Debug)]
pub struct EthLineRole;

impl EthLineRole {
    pub const NEVER: u8 = 0;
    pub const APPROVALS: u8 = 1;
    pub const GRANTS: u8 = 2;
    pub const EVIDENCE: u8 = 3;
    pub const ASSET_ESCROW: u8 = 4;
    pub const W6529_GATEWAY: u8 = 5;
    pub const CONSUMPTION_REGISTER: u8 = 6;
    pub const CHECKPOINT_MARK: u8 = 7;
    pub const NFT_MIRROR: u8 = 8;

    /// The roles rule version 18 opens: 4, 5 and 6.
    pub const fn opened(r: u8) -> bool {
        matches!(r, Self::ASSET_ESCROW | Self::W6529_GATEWAY | Self::CONSUMPTION_REGISTER)
    }

    /// The role's `maxData`: 160 for 4, 5 and 8, 128 for 6.
    pub const fn max_data(r: u8) -> Option<usize> {
        match r {
            Self::ASSET_ESCROW | Self::W6529_GATEWAY | Self::NFT_MIRROR => Some(160),
            Self::CONSUMPTION_REGISTER => Some(128),
            _ => None,
        }
    }
}

/// Events from the listed contracts, including burns on an NFT mirror.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventKind {
    Deposited,
    DepositRefunded,
    LimitSet,
    Burned,
    Consumed,
    NftBurned,
}

impl EventKind {
    pub const ALL: [EventKind; 6] = [
        EventKind::Deposited,
        EventKind::DepositRefunded,
        EventKind::LimitSet,
        EventKind::Burned,
        EventKind::Consumed,
        EventKind::NftBurned,
    ];

    /// The event's signature text.
    pub const fn signature(self) -> &'static str {
        match self {
            EventKind::Deposited => "Deposited(uint64,uint128,uint8,bytes32,uint64,address)",
            EventKind::DepositRefunded => "DepositRefunded(uint256)",
            EventKind::LimitSet => "LimitSet(uint8,uint128)",
            EventKind::Burned => "Burned(uint64,uint8,uint128,uint8,bytes32,address)",
            EventKind::Consumed => "Consumed(address,uint64,bytes32,address)",
            EventKind::NftBurned => "NftBurned(uint64,bytes32,uint64,uint8,bytes32,address)",
        }
    }

    /// Its first topic: keccak256 of the signature text.
    pub fn topic0(self) -> B32 {
        keccak256(self.signature().as_bytes())
    }

    /// Its number of topics.
    pub const fn topics(self) -> usize {
        match self {
            EventKind::Consumed => 1,
            _ => 2,
        }
    }

    /// Its fixed data length in bytes.
    pub const fn data_bytes(self) -> usize {
        match self {
            EventKind::Deposited | EventKind::Burned | EventKind::NftBurned => 160,
            EventKind::DepositRefunded => 0,
            EventKind::LimitSet => 32,
            EventKind::Consumed => 128,
        }
    }

    /// The roles whose test it passes.
    pub const fn of_role(self, r: u8) -> bool {
        matches!(
            (self, r),
            (EventKind::Deposited | EventKind::DepositRefunded | EventKind::LimitSet, EthLineRole::ASSET_ESCROW)
                | (EventKind::Burned | EventKind::LimitSet, EthLineRole::W6529_GATEWAY)
                | (EventKind::Consumed, EthLineRole::CONSUMPTION_REGISTER)
                | (EventKind::NftBurned, EthLineRole::NFT_MIRROR)
        )
    }
}

/// The role's test, on the topics alone: the first topic is one of the
/// role's event signatures and the number of topics is exactly that
/// event's. `None` when the log is not an event of the line.
pub fn role_test(r: u8, topics: &[B32]) -> Option<EventKind> {
    let first = topics.first()?;
    EventKind::ALL.into_iter().find(|k| k.of_role(r) && *first == k.topic0() && topics.len() == k.topics())
}

// ------------------------------------------------------------ records

/// A line's state.
pub mod state {
    pub const LISTED: u8 = 1;
    pub const LIVE: u8 = 2;
    pub const ENDED: u8 = 3;
    pub const DRAINED: u8 = 4;
}

/// An end by entry is never more than about a year of Ethereum ahead of
/// the next head.
pub const END_AHEAD_BLOCKS: u64 = 2_628_000;

/// A register ended by proof of changed code is read a day past its last
/// deadline, or past the block's time.
pub const REGISTER_END_LAG_SEC: u64 = 86_400;

/// T, the next head (the section's "T, the next head"): `(h div G +
/// ethAttestWindow) x G`, the highest number any head can take before the
/// next commit. 0 for a grid of 0, which 3.2 refuses.
pub fn next_head(h: u64, grid: u32, window: u16) -> u64 {
    crate::eth_input::window_top(h, grid, window).unwrap_or(0)
}

// ------------------------------------------------------------ events

/// SystemItem kind 0x0005.
pub const ETH_EVENTS: u16 = 0x0005;
/// The item's events, topics and data bounds: 1 to 64 events, each with 1
/// to 4 topics and at most 160 bytes of data.
pub const MAX_ITEM_EVENTS: u32 = 64;
pub const MAX_TOPICS: u32 = 4;
pub const MAX_DATA: u32 = 160;
/// An item's bytes with its kind and no event: 50.
pub const ITEM_FRAME: usize = 2 + 8 + 4 + 4 + 32;

pub const EVENT_TAG: &str = "6529.EthEvent.v1";
pub const LINK_TAG: &str = "6529.EthEventLink.v1";

/// One carried event of a listed line.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct EthEvent {
    pub line: u16,
    pub block_number: u64,
    /// Ethereum's: the log's place in its block, across every receipt.
    pub log_index: u32,
    pub topics: Vec<B32>,
    /// The log's true data length; `data` is cut to the role's maxData.
    pub data_length: u32,
    pub data: Vec<u8>,
}

impl EthEvent {
    /// Its CE bytes: `26 + 32 x topics + len(data)`.
    pub fn len(&self) -> usize {
        26 + 32 * self.topics.len() + self.data.len()
    }

    /// Never empty: an event's CE is at least 26 bytes.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Its CE.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.line.to_be_bytes());
        out.extend_from_slice(&self.block_number.to_be_bytes());
        out.extend_from_slice(&self.log_index.to_be_bytes());
        out.extend_from_slice(&(self.topics.len() as u32).to_be_bytes());
        for t in &self.topics {
            out.extend_from_slice(t);
        }
        out.extend_from_slice(&self.data_length.to_be_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.data);
    }

    /// From CE: the bounds are CE's (1 to 4 topics, at most 160 bytes of
    /// data, 0x0109 outside them), the rest the item's checks'.
    pub fn decode(r: &mut Reader<'_>) -> Result<EthEvent, u16> {
        let line = r.u16()?;
        let block_number = r.u64()?;
        let log_index = r.u32()?;
        let n = r.len_prefix(MAX_TOPICS)?;
        if n == 0 {
            return Err(codes::FIELD_BOUND);
        }
        let mut topics = Vec::with_capacity(n);
        for _ in 0..n {
            topics.push(r.b32()?);
        }
        let data_length = r.u32()?;
        let d = r.len_prefix(MAX_DATA)?;
        let data = r.take(d)?.to_vec();
        Ok(EthEvent { line, block_number, log_index, topics, data_length, data })
    }

    /// `keccak256(CE(list<bytes32> topics))`.
    pub fn topics_hash(&self) -> B32 {
        let mut b = Vec::with_capacity(4 + 32 * self.topics.len());
        b.extend_from_slice(&(self.topics.len() as u32).to_be_bytes());
        for t in &self.topics {
            b.extend_from_slice(t);
        }
        keccak256(&b)
    }

    /// Its `eventLeaf`, `account` its line's.
    pub fn leaf(&self, account: &[u8; 20]) -> B32 {
        event_leaf(self, account)
    }

    /// Its place in Ethereum's order.
    pub fn position(&self) -> (u64, u32) {
        (self.block_number, self.log_index)
    }
}

/// `eventLeaf`.
pub fn event_leaf(e: &EthEvent, account: &[u8; 20]) -> B32 {
    Abi::tagged(EVENT_TAG)
        .uint(e.line.into())
        .bytes32(&address_word(account))
        .uint(e.block_number.into())
        .uint(e.log_index.into())
        .bytes32(&e.topics_hash())
        .uint(e.data_length.into())
        .bytes32(&keccak256(&e.data))
        .hash()
}

/// `link(i) = H("6529.EthEventLink.v1", bytes32 eventLeaf(i), bytes32
/// link(i + 1))`.
pub fn link(leaf: &B32, next: &B32) -> B32 {
    Abi::tagged(LINK_TAG).bytes32(leaf).bytes32(next).hash()
}

/// Every link of a head's events: `out[i]` opens event i (from 0), and
/// `out[n]` is NO_EVENTS.
pub fn links(leaves: &[B32]) -> Vec<B32> {
    let mut out = vec![no_events(); leaves.len() + 1];
    for i in (0..leaves.len()).rev() {
        out[i] = link(&leaves[i], &out[i + 1]);
    }
    out
}

/// `eventsRoot = link(1)`: NO_EVENTS for no event.
pub fn events_root(leaves: &[B32]) -> B32 {
    links(leaves)[0]
}

/// SystemItem 0x0005 ETH_EVENTS: some of a committed head's events, from
/// its `first`, with the link after the last (`rest`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthEvents {
    pub number: u64,
    pub first: u32,
    pub events: Vec<EthEvent>,
    pub rest: B32,
}

impl EthEvents {
    /// Its body's CE.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len() - 2);
        out.extend_from_slice(&self.number.to_be_bytes());
        out.extend_from_slice(&self.first.to_be_bytes());
        out.extend_from_slice(&(self.events.len() as u32).to_be_bytes());
        for e in &self.events {
            e.encode_into(&mut out);
        }
        out.extend_from_slice(&self.rest);
        out
    }

    /// The SystemItem: `uint16 0x0005 || body`.
    pub fn system_item(&self) -> Vec<u8> {
        [&ETH_EVENTS.to_be_bytes()[..], &self.encode()].concat()
    }

    /// Its bytes with its kind: 50 and its events'.
    pub fn len(&self) -> usize {
        ITEM_FRAME + self.events.iter().map(EthEvent::len).sum::<usize>()
    }

    /// Whether it carries no event, which its decode refuses (1.24, "The
    /// item": 1 to 64 events).
    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Decodes a body after its kind: cut short 0x0101, a bound passed
    /// 0x0109 (no event or more than 64, an event with no topic or more
    /// than 4, data past 160 bytes; detail 0), bytes past its end 0x0102.
    pub fn decode_body(r: &mut Reader<'_>) -> Result<EthEvents, Reject> {
        let number = r.u64().map_err(Reject::new)?;
        let first = r.u32().map_err(Reject::new)?;
        let n = r.len_prefix(MAX_ITEM_EVENTS).map_err(Reject::new)?;
        if n == 0 {
            return Err(Reject::new(codes::FIELD_BOUND));
        }
        let mut events = Vec::with_capacity(n);
        for _ in 0..n {
            events.push(EthEvent::decode(r).map_err(Reject::new)?);
        }
        let rest = r.b32().map_err(Reject::new)?;
        r.finish().map_err(Reject::new)?;
        Ok(EthEvents { number, first, events, rest })
    }
}

// ------------------------------------------------------------ a head's events

/// A line as a key reads it before it signs: its account, role and range
/// of blocks (`fromBlock` above 0 once LIVE; `endBlock` 0 while it has no
/// end).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListedLine {
    pub line: u16,
    pub account: [u8; 20],
    pub role: u8,
    pub from_block: u64,
    pub end_block: u64,
}

/// An Ethereum log as a node's own reading gives it: the emitter, its
/// block, Ethereum's `logIndex` (its place across every receipt of the
/// block), its topics and its whole data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Log {
    pub account: [u8; 20],
    pub block_number: u64,
    pub log_index: u32,
    pub topics: Vec<B32>,
    pub data: Vec<u8>,
}

/// A mirror burn has a signature topic and an indexed sequence number.
pub fn is_nft_burn(topics: &[B32]) -> bool {
    role_test(EthLineRole::NFT_MIRROR, topics).is_some()
}

fn log_limit(role: u8, topics: &[B32]) -> Option<usize> {
    role_test(role, topics)?;
    EthLineRole::max_data(role)
}

/// The events of a head (the section's "The events of a head"): every log
/// of `logs`, in ascending (blockNumber, logIndex), in a block b with
/// `above < b <= to`, emitted by the account of a line whose `fromBlock` is
/// above 0, with `fromBlock <= b` and (`endBlock` 0 or `b < endBlock`),
/// that passes the line's role test; its data cut to the role's `maxData`
/// and `dataLength` its true length. With their accounts, for the leaves.
pub fn events_of(logs: &[Log], lines: &[ListedLine], above: u64, to: u64) -> Vec<(EthEvent, [u8; 20])> {
    let mut sorted: Vec<&Log> = logs.iter().collect();
    sorted.sort_by_key(|l| (l.block_number, l.log_index));
    let mut out = Vec::new();
    for lg in sorted {
        let b = lg.block_number;
        if b <= above || b > to {
            continue;
        }
        let Some(ln) = lines.iter().find(|x| x.account == lg.account) else {
            continue;
        };
        if ln.from_block == 0 || b < ln.from_block || (ln.end_block != 0 && b >= ln.end_block) {
            continue;
        }
        let Some(max) = log_limit(ln.role, &lg.topics) else {
            continue;
        };
        let cut = lg.data[..lg.data.len().min(max)].to_vec();
        let e = EthEvent {
            line: ln.line,
            block_number: b,
            log_index: lg.log_index,
            topics: lg.topics.clone(),
            data_length: u32::try_from(lg.data.len()).unwrap_or(u32::MAX),
            data: cut,
        };
        out.push((e, ln.account));
    }
    out
}

/// The leaves and the root of a head's events.
pub fn root_of(events: &[(EthEvent, [u8; 20])]) -> B32 {
    let leaves: Vec<B32> = events.iter().map(|(e, a)| e.leaf(a)).collect();
    events_root(&leaves)
}

/// A proposer's cut (P53, not validity): from the `first` undelivered
/// event, as many as fit `room` bytes of SYSTEM with the item's 50 and at
/// most 64, with the link after the last. `None` when none fits.
pub fn item_for(number: u64, events: &[(EthEvent, [u8; 20])], first: u32, room: usize) -> Option<EthEvents> {
    let leaves: Vec<B32> = events.iter().map(|(e, a)| e.leaf(a)).collect();
    let lk = links(&leaves);
    let start = usize::try_from(first).ok()?;
    let mut size = ITEM_FRAME;
    let mut out = Vec::new();
    for (e, _) in events.iter().skip(start) {
        if size + e.len() > room || out.len() == MAX_ITEM_EVENTS as usize {
            break;
        }
        size += e.len();
        out.push(e.clone());
    }
    if out.is_empty() {
        return None;
    }
    let rest = lk[start + out.len()];
    Some(EthEvents { number, first, events: out, rest })
}

// ------------------------------------------------------------ codes

/// The section's block verdicts' details: check 1's three.
pub mod head_detail {
    pub const NUMBER: u32 = 1;
    pub const NONE_LEFT: u32 = 2;
    pub const FIRST: u32 = 3;
}

/// 0x0424's detail from rule version 18: a head while the head before has
/// events not delivered.
pub const HEAD_RULE_EVENTS_WAIT: u32 = 8;

/// A refusal of the item's check 1.
pub fn head_refused(detail: u32) -> Reject {
    Reject { code: codes::ETH_EVENTS_HEAD, detail }
}

/// A refusal of the item's check 2, at the event's 1-based place.
pub fn form_refused(place: u32) -> Reject {
    Reject { code: codes::ETH_EVENTS_FORM, detail: place }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hex;

    fn event(line: u16, block: u64, log_index: u32, k: EventKind) -> EthEvent {
        let mut topics = vec![k.topic0()];
        if k.topics() == 2 {
            topics.push(ZERO32);
        }
        EthEvent {
            line,
            block_number: block,
            log_index,
            topics,
            data_length: k.data_bytes() as u32,
            data: vec![0; k.data_bytes()],
        }
    }

    #[test]
    fn the_keys_and_the_entry() {
        assert_eq!(KEYS_ETHLINES.len(), 34);
        assert_eq!(
            (KEYS_ETHLINES[0], KEYS_ETHLINES[1], KEYS_ETHLINES[2], KEYS_ETHLINES[33]),
            (0x120A, 0x120B, 0x1221, 0x1240)
        );
        assert!(KEYS_ETHLINES.windows(2).all(|w| w[0] < w[1]));
        let p = entry_params();
        assert_eq!(p.len(), 35, "the 34 keys and ethAttestWindow");
        assert_eq!(p[2], (0x1210, vec![0, 1]));
        assert_eq!(p[0], (0x120A, vec![0, 32]));
        assert!(p[3..].iter().all(|(_, v)| *v == vec![0; 63]));
        assert_eq!(params::key_name_type(0x1221), Some(("ethLine.1".into(), params::Ce::EthLine)));
        assert_eq!(params::key_name_type(0x1240).map(|n| n.0), Some("ethLine.32".into()));
        assert_eq!(params::key_type(0x1241), None);
        // Only the row that registers them and the rows after it; rule set
        // L none.
        let row = crate::versions::FIRST_CHAIN.iter().position(|r| r.keys_added.contains(&KEYS_ETHLINES[0]));
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            for k in KEYS_ETHLINES {
                let held = row.is_some_and(|i| v > i as u32);
                assert_eq!(params::is_registered(v, k), held, "rule version {v}, 0x{k:04X}");
            }
        }
        assert!(KEYS_ETHLINES.iter().all(|k| !params::registered_keys_l(1).contains(k)));
    }

    #[test]
    fn the_preview_has_the_lines_and_valid_values() {
        let start = crate::rules::EthStart { number: 23_000_000, hash: [0x5a; 32], timestamp: 1_760_000_000 };
        let r = Rules::eth_lines_preview([1; 32], start);
        assert!(r.eth_input() && r.eth_lines() && !r.bridge());
        assert!(!Rules::eth_input_preview([1; 32], start).eth_lines());
        assert!(!Rules::v1([1; 32]).eth_lines() && !Rules::with_later_ops([1; 32]).eth_lines());
        assert_eq!(r.bridge_family_faults_test_only(), Vec::<String>::new());
        // Each param round-trips through the rule set.
        for (k, v) in entry_params() {
            assert_eq!(r.param(k).as_ref(), Some(&v), "0x{k:04X}");
        }
        // Without the input, the switch is a fault.
        let mut alone = Rules::v1([1; 32]);
        set_entry_values(&mut alone);
        assert!(alone.bridge_family_faults_test_only().iter().any(|f| f.starts_with("the listed contracts only with")));
        // The rules, each alone.
        let mut bad = r.clone();
        bad.eth_line_params[3] =
            EthLineParam { account: [1; 20], code_hash: [2; 32], role: 7, rank: 1, share: 1, last_block: 0 };
        assert_eq!(
            bad.bridge_family_faults_test_only()[0],
            "each set ethLine.<i> has a non-zero account and codeHash, a role of 4, 5 or 6, a rank from 1 to 9 and a share of at least 1"
        );
        let bad = Rules { eth_attest_window: 2, ..r.clone() };
        assert!(bad.bridge_family_faults_test_only().contains(&"ethAttestWindow is 1".to_string()));
        let bad = Rules { eth_line_proof_ms: 599_999, ..r.clone() };
        let faults = bad.bridge_family_faults_test_only();
        assert!(faults.contains(&"ethLineProofMs from 600,000 to 86,400,000".to_string()), "{faults:?}");
        // Rule (5) takes the place of 1.19's rule (10), with
        // ethAttestItemsMax at least 1 (vector rv15RuleSets'
        // "ethAttestItemsMax 0").
        let items = "ethAttestItemsMax at least 1, and tdhAttestItemsMax and ethAttestItemsMax together at most SYSTEM's maxItems less 2";
        let zero = Rules { eth_attest_items_max: 0, ..r.clone() };
        assert_eq!(zero.bridge_family_faults_test_only(), vec![items.to_string()]);
        let max = u32::from(r.section_cap(crate::rules::SECTION_SYSTEM).max_items);
        let full = Rules { eth_attest_items_max: (max - 2 - u32::from(r.tdh_attest_items_max)) as u16, ..r.clone() };
        assert_eq!(full.bridge_family_faults_test_only(), Vec::<String>::new());
        let over = Rules { eth_attest_items_max: full.eth_attest_items_max + 1, ..r.clone() };
        assert_eq!(over.bridge_family_faults_test_only(), vec![items.to_string()]);
        // 1.19's rule (10) runs only where rule version 18's keys are not
        // held: here the rule set holds rule version 13's keys alone.
        assert_eq!(zero.eth_faults_test_only().len(), 1);
    }

    #[test]
    fn a_line_param_round_trips() {
        let p = EthLineParam { account: [0xaa; 20], code_hash: [0xbb; 32], role: 4, rank: 2, share: 3, last_block: 77 };
        let b = p.encode();
        assert_eq!(b.len(), 63);
        assert_eq!(EthLineParam::decode(&b), Some(p));
        assert_eq!(EthLineParam::decode(&b[..62]), None);
        assert!(p.is_set() && p.valid());
        assert!(!EthLineParam::ZERO.is_set());
        assert!(!EthLineParam { rank: 10, ..p }.valid() && !EthLineParam { share: 0, ..p }.valid());
    }

    #[test]
    fn the_roles_tests() {
        for k in EventKind::ALL {
            let e = event(1, 1, 0, k);
            for r in 0..=8u8 {
                assert_eq!(role_test(r, &e.topics) == Some(k), k.of_role(r), "{k:?} role {r}");
            }
            // One topic more or fewer fails.
            let mut more = e.topics.clone();
            more.push(ZERO32);
            assert_eq!(role_test(4, &more), None);
            assert_eq!(role_test(5, &more), None);
            assert_eq!(role_test(6, &more), None);
        }
        assert_eq!(role_test(4, &[]), None);
        assert_eq!(EthLineRole::max_data(4), Some(160));
        assert_eq!(EthLineRole::max_data(6), Some(128));
        assert_eq!(EthLineRole::max_data(7), None);
    }

    #[test]
    fn sizes_and_codec() {
        // The section's sizes: 250 for a deposit or either burn, 186 for a
        // Consumed, 122 for a LimitSet, 90 for a DepositRefunded.
        let sizes: Vec<usize> = EventKind::ALL.iter().map(|k| event(1, 1, 0, *k).len()).collect();
        assert_eq!(sizes, [250, 90, 122, 250, 186, 250]);
        let it = EthEvents {
            number: 64,
            first: 0,
            events: vec![event(1, 40, 3, EventKind::Burned), event(2, 41, 0, EventKind::Consumed)],
            rest: no_events(),
        };
        let b = it.system_item();
        assert_eq!(b.len(), it.len());
        assert_eq!(b.len(), 50 + 250 + 186);
        let mut r = Reader::new(&b[2..]);
        assert_eq!(EthEvents::decode_body(&mut r), Ok(it.clone()));
        let empty = EthEvents { number: 1, first: 0, events: vec![], rest: ZERO32 };
        assert_eq!(empty.system_item().len(), ITEM_FRAME);
        // No event, and an event with no topic, are outside CE's bounds
        // (1 to 64 events, 1 to 4 topics): 0x0109, detail 0.
        let bound = |x: &EthEvents| {
            let b = x.system_item();
            EthEvents::decode_body(&mut Reader::new(&b[2..])).map_err(|r| (r.code, r.detail))
        };
        assert_eq!(bound(&empty), Err((codes::FIELD_BOUND, 0)));
        let mut bare = it.clone();
        bare.events[1].topics.clear();
        assert_eq!(bound(&bare), Err((codes::FIELD_BOUND, 0)));
        // Data over CE's 160 is a bound.
        let mut long = it.clone();
        long.events[0].data = vec![0; 161];
        let b = long.system_item();
        assert_eq!(EthEvents::decode_body(&mut Reader::new(&b[2..])).map_err(|r| r.code), Err(codes::FIELD_BOUND));
    }

    #[test]
    fn each_count_is_judged_when_it_is_read() {
        // 1.24, "The item": a count out of bounds is 0x0109, detail 0,
        // whatever follows it; the same bytes with the count in bounds are
        // a value cut short, 0x0101, or bytes past the end, 0x0102.
        let at = |b: &[u8]| EthEvents::decode_body(&mut Reader::new(&b[2..])).map_err(|r| (r.code, r.detail));
        let one =
            EthEvents { number: 64, first: 0, events: vec![event(1, 40, 3, EventKind::Burned)], rest: no_events() };
        let none = EthEvents { events: vec![], ..one.clone() };
        let many = EthEvents { events: vec![one.events[0].clone(); 65], ..one.clone() };
        let mut bare = one.clone();
        bare.events[0].topics.clear();
        let mut five = one.clone();
        five.events[0].topics.resize(5, ZERO32);
        // The events' count ends at byte 18 with the kind, the first
        // event's topics' count at byte 36.
        for (x, end) in [(&none, 18), (&many, 18), (&bare, 36), (&five, 36)] {
            assert_eq!(at(&x.system_item()[..end]), Err((codes::FIELD_BOUND, 0)), "{end}");
        }
        assert_eq!(at(&one.system_item()[..18]), Err((codes::MALFORMED, 0)));
        assert_eq!(at(&one.system_item()[..36]), Err((codes::MALFORMED, 0)));
        assert_eq!(at(&[none.system_item(), vec![0]].concat()), Err((codes::FIELD_BOUND, 0)));
        assert_eq!(at(&[one.system_item(), vec![0]].concat()), Err((codes::TRAILING_BYTES, 0)));
    }

    #[test]
    fn links_end_at_no_events() {
        assert_eq!(hex(&events_root(&[])), hex(&no_events()));
        let a = event(1, 10, 0, EventKind::Burned).leaf(&[1; 20]);
        let b = event(1, 11, 0, EventKind::Burned).leaf(&[1; 20]);
        let l = links(&[a, b]);
        assert_eq!(l.len(), 3);
        assert_eq!(l[2], no_events());
        assert_eq!(l[1], link(&b, &no_events()));
        assert_eq!(l[0], link(&a, &l[1]));
        assert_eq!(events_root(&[a, b]), l[0]);
    }

    #[test]
    fn a_heads_events_and_a_proposers_cut() {
        let lines = [
            ListedLine { line: 1, account: [1; 20], role: EthLineRole::W6529_GATEWAY, from_block: 10, end_block: 0 },
            ListedLine {
                line: 2,
                account: [2; 20],
                role: EthLineRole::CONSUMPTION_REGISTER,
                from_block: 10,
                end_block: 40,
            },
            ListedLine { line: 3, account: [3; 20], role: EthLineRole::ASSET_ESCROW, from_block: 0, end_block: 0 },
        ];
        let log = |a: u8, b: u64, i: u32, k: EventKind, extra: usize| Log {
            account: [a; 20],
            block_number: b,
            log_index: i,
            topics: event(0, b, i, k).topics,
            data: vec![0; k.data_bytes() + extra],
        };
        let logs = vec![
            log(2, 33, 1, EventKind::Consumed, 0),
            log(1, 33, 0, EventKind::Burned, 0),
            log(1, 9, 0, EventKind::Burned, 0),     // below fromBlock
            log(2, 40, 0, EventKind::Consumed, 0),  // at endBlock
            log(3, 34, 0, EventKind::Deposited, 0), // a line not live
            log(9, 34, 0, EventKind::Burned, 0),    // no line
            log(1, 35, 0, EventKind::Consumed, 0),  // fails the role test
            log(2, 36, 0, EventKind::Consumed, 32), // cut to 128
            log(1, 70, 0, EventKind::Burned, 0),    // above the head
        ];
        let ev = events_of(&logs, &lines, 32, 64);
        let got: Vec<(u16, u64, u32, u32, usize)> =
            ev.iter().map(|(e, _)| (e.line, e.block_number, e.log_index, e.data_length, e.data.len())).collect();
        assert_eq!(got, [(1, 33, 0, 160, 160), (2, 33, 1, 128, 128), (2, 36, 0, 160, 128)]);
        // A cut of two in 500 bytes, then the rest.
        let first = item_for(64, &ev, 0, 500).unwrap();
        assert_eq!((first.events.len(), first.len()), (2, 50 + 250 + 186));
        let second = item_for(64, &ev, 2, 2_048).unwrap();
        assert_eq!((second.first, second.events.len(), second.rest), (2, 1, no_events()));
        assert_eq!(first.rest, links(&ev.iter().map(|(e, a)| e.leaf(a)).collect::<Vec<_>>())[2]);
        assert_eq!(item_for(64, &ev, 0, 100), None);
        assert_eq!(root_of(&ev), events_root(&ev.iter().map(|(e, a)| e.leaf(a)).collect::<Vec<_>>()));
    }

    #[test]
    fn the_next_head() {
        // With ethAttestWindow 1, T is the next grid number.
        assert_eq!(next_head(96, 32, 1), 128);
        assert_eq!(next_head(100, 32, 1), 128);
        assert_eq!(next_head(5, 0, 1), 0);
    }
}
