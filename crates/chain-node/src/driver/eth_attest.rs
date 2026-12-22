//! Ethereum head attestations on this node (rule version 13, P61
//! "Ethereum input"): the message on `chain-eth-attest`, the pool that
//! holds and aggregates them, the block this node's keys sign, and the
//! alert when a committed head differs from this node's own reading.
//!
//! **The message** ([`EthAttestMsg`]) is one key's attestation:
//!
//! ```text
//! uint8 version 1 || EthHead (uint64 number, bytes32 hash, bytes32 stateRoot,
//! bytes32 receiptsRoot, uint64 timestamp) || bytes32 eventsRoot || uint32 round ||
//! uint8 sourceClass || bytes32 keyId || bytes96 signature
//! ```
//!
//! 278 bytes. The message is the network's, not the chain's: blocks carry
//! aggregates (`chain_exec::eth::head::EthHeadAttest`).
//!
//! **The pool** ([`EthPool`]) keeps checked signatures by claim (head,
//! eventsRoot, round, class) and key, one claim per key and (number,
//! round): the first it holds. The chain counts a key once a (number,
//! round) whichever root it signed, and two roots of one key are no 8.5
//! incident, so a second root is ignored and kept as nothing. The
//! proposer's pick ([`EthPool::pick`]) gives at most `ethAttestItemsMax`
//! aggregates of the block's round, each of the keys new to the pair on
//! the block's state, heads that pass the item's head rules at the
//! block's time, highest number first and given in ascending number, so
//! an item that commits its head never leaves a later item below the new
//! head.
//!
//! **Signing** ([`EthSigner::due`]): a rule of the node, not of validity.
//! The window is read from this node's own head state (`EthInput.head`);
//! the key signs the highest grid block of the window that its source
//! holds as final, for the round of its clock's UTC day, at most one root
//! for one (number, round); at each round's start it signs again the block
//! it would sign while no head at or above it is committed. It signs
//! nothing at or past `ethKnownUntil`, nothing of another chain than
//! `ethChainId`, and nothing while the input is frozen.
//!
//! **Liveness.** Nothing here holds or refuses a block: a committed head
//! that differs from this node's reading is an alert ([`differs`]), never
//! a vote against it. No Ethereum read runs on the driver's thread: the
//! duty reads through [`Background`], whose thread does the reading, so a
//! source that takes minutes delays a signature, never a block.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_block::votes::SigSum;
use chain_exec::consensus::slot::Committed;
use chain_exec::consensus::{Bls, Counted, RosterLists};
use chain_exec::eth::head::{head_rules, rule_head, EthHeadAttest};
use chain_exec::typed::{self, EthRound};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::consensus::{participates, participation_bits};
use chain_tx::eth_input::{self as ei, EthHead};
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;

use super::chain::Gossip;
use super::duties::{Duty, EthAttestSign, Shared};
use super::inbox::{AttestIn, Peer, Ticket};
use super::join::Reads;
use super::ports::{Cx, Follow};
use crate::engine::Engine;
use crate::store::Store;

/// The message's version byte.
pub const VERSION: u8 = 1;

/// A message's length: 278 bytes.
pub const MSG_LEN: usize = 1 + 112 + 32 + 4 + 1 + 32 + 96;

/// The topic's cap on a message, a little above [`MSG_LEN`].
pub const MSG_MAX: usize = 288;
const _: () = assert!(MSG_LEN <= MSG_MAX);

/// The most signatures the pool holds; past it a new one is dropped.
pub const MAX_SIGS: usize = 16_384;

/// What a key signs and an item counts: a head, its events root, the round
/// and the source class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EthClaim {
    pub head: EthHead,
    pub events_root: B32,
    pub round: u32,
    pub source_class: u8,
}

impl EthClaim {
    /// `attestRoot = H("6529.EthAttestRoot.v1", headLeaf, eventsRoot)`.
    pub fn attest_root(&self) -> B32 {
        ei::attest_root(&self.head.leaf(), &self.events_root)
    }

    /// Its `ethAttestDigest` on the network `network_id` reading chain
    /// `chain_id`.
    pub fn digest(&self, network_id: &B32, chain_id: u64) -> B32 {
        ei::attest_digest(network_id, chain_id, self.round, &self.attest_root(), self.source_class)
    }

    /// What a key's signer signs for it.
    pub fn sign(&self, chain_id: u64) -> EthAttestSign {
        EthAttestSign { chain_id, round: self.round, attest_root: self.attest_root(), source_class: self.source_class }
    }

    /// The item of this claim with `signers` and `aggregate`.
    pub fn item(&self, signers: Vec<u8>, aggregate: [u8; 96]) -> EthHeadAttest {
        EthHeadAttest {
            head: self.head,
            events_root: self.events_root,
            round: self.round,
            source_class: self.source_class,
            signers,
            aggregate,
        }
    }
}

/// One key's attestation on `chain-eth-attest` (module doc).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthAttestMsg {
    pub claim: EthClaim,
    pub key_id: B32,
    pub signature: [u8; 96],
}

impl EthAttestMsg {
    pub fn encode(&self) -> Vec<u8> {
        let c = &self.claim;
        let mut out = Vec::with_capacity(MSG_LEN);
        out.push(VERSION);
        out.extend_from_slice(&c.head.encode());
        out.extend_from_slice(&c.events_root);
        out.extend_from_slice(&c.round.to_be_bytes());
        out.push(c.source_class);
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&self.signature);
        out
    }

    /// The message of exactly [`MSG_LEN`] bytes, version 1, class 1 or 2;
    /// `None` for anything else.
    pub fn decode(b: &[u8]) -> Option<EthAttestMsg> {
        if b.len() != MSG_LEN || b[0] != VERSION {
            return None;
        }
        let u64_at = |i: usize| u64::from_be_bytes(b[i..i + 8].try_into().unwrap_or_default());
        let b32_at = |i: usize| -> B32 { b[i..i + 32].try_into().unwrap_or_default() };
        let head = EthHead {
            number: u64_at(1),
            hash: b32_at(9),
            state_root: b32_at(41),
            receipts_root: b32_at(73),
            timestamp: u64_at(105),
        };
        let round = u32::from_be_bytes(b[145..149].try_into().ok()?);
        let source_class = b[149];
        if !matches!(source_class, ei::CLASS_OWN_NODE | ei::CLASS_VERIFIED) {
            return None;
        }
        Some(EthAttestMsg {
            claim: EthClaim { head, events_root: b32_at(113), round, source_class },
            key_id: b32_at(150),
            signature: b[182..278].try_into().ok()?,
        })
    }
}

/// What this node reads of Ethereum, the port the node fills from its own
/// Ethereum client checked against its light client, or its light client
/// alone (P53 11.1; P27 2.3, 3.2). A header counts only once keccak256 of
/// its RLP links to the finalized block's hash by parent hashes (P27 3.3)
/// and it decodes under the release's schema for its timestamp (P27 2.5).
pub trait EthReading: Send + Sync {
    /// The source's chain, class and finalized number; `None` while it
    /// holds none.
    fn finalized(&self) -> Option<Finalized>;

    /// The finalized block `number`'s head, checked; `None` when it isn't
    /// held (yet).
    fn head(&self, number: u64) -> Option<EthHead>;

    /// Rule version 18 (P61 "Listed contracts on the Ethereum input"):
    /// every log `accounts` emitted in the finalized blocks `from..=to`,
    /// each block's logs checked against its checked header's receipts
    /// root, with Ethereum's `logIndex`; `None` until every block of the
    /// range is held. A key signs a root only once it holds every log of
    /// the range from its own node or light client. Required, with no
    /// default: a reading that wraps another must pass its logs on, or the
    /// node signs no head once a line is live (devnet, 1 Dec).
    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>>;
}

/// A source's finalized block, as [`EthReading::finalized`] gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Finalized {
    /// The Ethereum chain id the source reads.
    pub chain_id: u64,
    /// 1 its own node checked against its light client, 2 its light client.
    pub class: u8,
    pub number: u64,
}

/// A reading set later, as the node's Ethereum source comes up
/// ([`ReadingSlot::set`]); none until then.
#[derive(Default)]
pub struct ReadingSlot(std::sync::RwLock<Option<Arc<dyn EthReading>>>);

impl ReadingSlot {
    /// The reading from now on; a second call replaces the first.
    pub fn set(&self, r: Arc<dyn EthReading>) {
        *self.0.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
    }

    fn get(&self) -> Option<Arc<dyn EthReading>> {
        self.0.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }
}

impl EthReading for ReadingSlot {
    fn finalized(&self) -> Option<Finalized> {
        self.get()?.finalized()
    }
    fn head(&self, number: u64) -> Option<EthHead> {
        self.get()?.head(number)
    }
    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
        self.get()?.logs(from, to, accounts)
    }
}

/// How often [`Background`]'s thread reads the source's finalized block
/// and tries again a head it couldn't read.
pub const READ_EVERY_MS: u64 = 1_000;

/// How many heads [`Background`] keeps: the highest numbers it read.
pub const HEADS_KEPT: usize = 256;

/// A reading that never waits on its source, for the driver's thread: a
/// thread of its own reads the source's finalized block every
/// [`READ_EVERY_MS`] and each head asked for, and [`EthReading::head`]
/// gives what it has read. A head not read yet is `None` and is read next:
/// the duty signs it on a later pass. Reading a head links its header to
/// the light client's anchor by parent hashes, which takes minutes for a
/// block thousands below it (the opening's `ethStart`, after a long stop):
/// on the driver's thread that held every duty, block making among them.
pub struct Background(Arc<(std::sync::Mutex<Cache>, std::sync::Condvar)>);

/// How many log ranges [`Background`] keeps: the last ones read.
pub const LOG_RANGES_KEPT: usize = 16;

/// A range of logs asked of a reading: from, to and the accounts.
type LogRange = (u64, u64, Vec<[u8; 20]>);

/// [`Background`]'s reads.
#[derive(Default)]
struct Cache {
    finalized: Option<Finalized>,
    heads: BTreeMap<u64, EthHead>,
    /// Asked for and not read yet.
    wanted: std::collections::BTreeSet<u64>,
    /// Rule version 18: the log ranges read, the last read last.
    logs: Vec<(LogRange, Vec<chain_tx::eth_lines::Log>)>,
    /// Log ranges asked for and not read yet.
    wanted_logs: std::collections::BTreeSet<LogRange>,
}

impl Background {
    /// `inner` read on a thread of its own, which ends once the reading is
    /// dropped; `inner` itself if the thread doesn't start.
    pub fn spawn(inner: Arc<dyn EthReading>) -> Arc<dyn EthReading> {
        let cell = Arc::new((std::sync::Mutex::new(Cache::default()), std::sync::Condvar::new()));
        let weak = Arc::downgrade(&cell);
        let source = inner.clone();
        match std::thread::Builder::new().name("eth-reading".into()).spawn(move || read_loop(&weak, &*source)) {
            Ok(_) => Arc::new(Background(cell)),
            Err(e) => {
                tracing::warn!("chain: the Ethereum reading's thread didn't start ({e}); reading on the driver's");
                inner
            }
        }
    }
}

fn cache(m: &std::sync::Mutex<Cache>) -> std::sync::MutexGuard<'_, Cache> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// When the reading first holds a finalized block: once after a start, and
/// once again after a time with none, with how long it took, for
/// operators. A source that stops answering keeps its last finalized block
/// at this layer (the node's source says its own failures), so no line
/// here says the source is lost.
struct Readiness {
    /// Since when the reading has held no finalized block; `None` while it
    /// holds one.
    since: Option<std::time::Instant>,
}

impl Readiness {
    fn new(now: std::time::Instant) -> Readiness {
        Readiness { since: Some(now) }
    }

    /// The line to say for `finalized`, read at `now`, if any.
    fn note(&mut self, finalized: Option<&Finalized>, now: std::time::Instant) -> Option<String> {
        match (finalized, self.since) {
            (Some(f), Some(t)) => {
                self.since = None;
                let secs = now.saturating_duration_since(t).as_secs();
                Some(format!("chain: Ethereum reading ready: finalized block {}, after {secs} s", f.number))
            }
            (None, None) => {
                self.since = Some(now);
                None
            }
            _ => None,
        }
    }
}

/// The line for a head the chain committed above this node's reading
/// (`reading`, on `chain_id`), once a head: `said` keeps the last head
/// said. A head commits once enough keys have signed it; a node that reads
/// finality later than they do finds it committed and has nothing to sign
/// ([`to_sign`]), by design, and says so here rather than nothing.
fn committed_before(h: &EthHead, reading: Option<Finalized>, chain_id: u64, said: &mut Option<u64>) -> Option<String> {
    let f = reading.filter(|f| f.chain_id == chain_id)?;
    if h.number <= f.number || *said == Some(h.number) {
        return None;
    }
    *said = Some(h.number);
    Some(format!(
        "chain: the chain committed Ethereum head {} before this node read it final; this node's reading was at {}",
        h.number, f.number
    ))
}

/// [`Background`]'s thread: the finalized block, then each head asked for,
/// highest first, then each log range asked for, the highest end first,
/// then a wait for the next ask or [`READ_EVERY_MS`].
fn read_loop(cell: &std::sync::Weak<(std::sync::Mutex<Cache>, std::sync::Condvar)>, source: &dyn EthReading) {
    let mut ready = Readiness::new(std::time::Instant::now());
    loop {
        let finalized = source.finalized();
        if let Some(line) = ready.note(finalized.as_ref(), std::time::Instant::now()) {
            tracing::info!("{line}");
        }
        let wanted: Vec<u64> = match cell.upgrade() {
            Some(c) => {
                let mut g = cache(&c.0);
                g.finalized = finalized;
                std::mem::take(&mut g.wanted).into_iter().rev().collect()
            }
            None => return,
        };
        for number in wanted {
            let head = source.head(number);
            let Some(c) = cell.upgrade() else { return };
            if let Some(h) = head {
                let mut g = cache(&c.0);
                g.heads.insert(number, h);
                while g.heads.len() > HEADS_KEPT {
                    g.heads.pop_first();
                }
            }
        }
        // The log ranges asked for, through the source's own reading (each
        // block's receipts checked against its header's receiptsRoot).
        let ranges: Vec<LogRange> = match cell.upgrade() {
            Some(c) => std::mem::take(&mut cache(&c.0).wanted_logs).into_iter().rev().collect(),
            None => return,
        };
        for range in ranges {
            let logs = source.logs(range.0, range.1, &range.2);
            let Some(c) = cell.upgrade() else { return };
            if let Some(l) = logs {
                let mut g = cache(&c.0);
                g.logs.retain(|(r, _)| *r != range);
                g.logs.push((range, l));
                if g.logs.len() > LOG_RANGES_KEPT {
                    g.logs.remove(0);
                }
            }
        }
        let Some(c) = cell.upgrade() else { return };
        let g = cache(&c.0);
        if g.wanted.is_empty() && g.wanted_logs.is_empty() {
            let wait = std::time::Duration::from_millis(READ_EVERY_MS);
            drop(c.1.wait_timeout(g, wait).unwrap_or_else(std::sync::PoisonError::into_inner));
        }
    }
}

impl EthReading for Background {
    fn finalized(&self) -> Option<Finalized> {
        cache(&self.0 .0).finalized
    }

    fn head(&self, number: u64) -> Option<EthHead> {
        let mut g = cache(&self.0 .0);
        if let Some(h) = g.heads.get(&number) {
            return Some(*h);
        }
        if g.wanted.insert(number) {
            self.0 .1.notify_one();
        }
        None
    }

    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
        let range: LogRange = (from, to, accounts.to_vec());
        let mut g = cache(&self.0 .0);
        if let Some((_, l)) = g.logs.iter().find(|(r, _)| *r == range) {
            return Some(l.clone());
        }
        if g.wanted_logs.insert(range) {
            self.0 .1.notify_one();
        }
        None
    }
}

/// No reading: a node with no Ethereum source signs no head.
pub struct NoReading;

impl EthReading for NoReading {
    fn finalized(&self) -> Option<Finalized> {
        None
    }
    fn head(&self, _: u64) -> Option<EthHead> {
        None
    }
    fn logs(&self, _: u64, _: u64, _: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
        None
    }
}

/// The grid block a key signs above head `h` when its source holds
/// `finalized` as final: the highest multiple of `ethGridBlocks` in the
/// window at or below `finalized`, `None` when none is above `h`.
pub fn to_sign(h: &EthHead, rules: &Rules, finalized: u64) -> Option<u64> {
    let g = u64::from(rules.eth_grid_blocks);
    let top = ei::window_top(h.number, rules.eth_grid_blocks, rules.eth_attest_window)?;
    let n = top.min(finalized);
    let n = n - n.checked_rem(g)?;
    (n > h.number).then_some(n)
}

/// Why this node signs no head now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotDue {
    /// The rule set has no Ethereum input, or it is frozen.
    Off,
    /// No source, or its finalized block isn't above the head's window.
    Nothing,
    /// The source reads another chain than `ethChainId`.
    OtherChain { reads: u64, rules: u64 },
    /// The block is younger than `ethMinAgeMs`: wait.
    TooYoung { number: u64 },
    /// The block is at or past `ethKnownUntil`: this release signs no more.
    KnownUntil { number: u64 },
    /// The source doesn't hold the block's checked header yet.
    NotHeld { number: u64 },
    /// Rule version 18: the source doesn't hold every log of the live
    /// lines in blocks `from..=to` yet, so no events root for `number`.
    LogsNotHeld { number: u64, from: u64, to: u64 },
    /// Rule version 18: no events root for `number`: the lines on the head
    /// didn't read here (`why` is the read's error), or `due` was given none
    /// (`why` is "no lines given"). An empty list would sign NO_EVENTS for a
    /// head whose lines are live.
    LinesUnread { number: u64, why: String },
    /// An own key signed another root for (number, round) already.
    OtherRoot { number: u64, round: u32 },
}

/// The node's own signing state: one root a (number, round), in memory.
/// The chain counts a key once a (number, round) whichever root it signed,
/// and two roots are no incident, so nothing more is kept across a
/// restart.
#[derive(Debug, Default)]
pub struct EthSigner {
    signed: BTreeMap<(u64, u32), B32>,
}

impl EthSigner {
    /// The claim this node's keys sign now on a head state whose
    /// `EthInput.head` is `h`, in `round`, at `now_ms`, from `reading`
    /// (module doc). `Ok` with the claim; the same claim again until a
    /// head at or above it is committed, which the caller's keys sign once
    /// each. It is given no lines, so under rule version 18 it signs
    /// nothing (`LinesUnread`): the head with its lines goes to
    /// [`Self::due_on`].
    pub fn due(
        &self,
        h: &EthHead,
        rules: &Rules,
        reading: &dyn EthReading,
        round: u32,
        now_ms: u64,
    ) -> Result<EthClaim, NotDue> {
        let lines: Result<&[chain_tx::eth_lines::ListedLine], &str> = match rules.eth_lines() {
            true => Err("no lines given"),
            false => Ok(&[]),
        };
        self.due_with(h, rules, reading, round, now_ms, lines)
    }

    /// `due_with` on a head as a key reads it ([`record_and_lines`]): the
    /// rule head of its record, and its lines or the read's error. The
    /// duty signs through it, so a unit test covers what the duty passes.
    pub fn due_on(
        &self,
        read: &HeadRead,
        rules: &Rules,
        reading: &dyn EthReading,
        round: u32,
        now_ms: u64,
    ) -> Result<EthClaim, NotDue> {
        let (record, lines) = read;
        self.due_with(&rule_head(record), rules, reading, round, now_ms, lines.as_deref().map_err(String::as_str))
    }

    /// `due` with the lines on the head (rule version 18): the claim's
    /// `eventsRoot` is the root of the head's events (`eth_lines::events_of`)
    /// over the logs this node's reading holds for the blocks after the
    /// head, `LogsNotHeld` until it holds them all; NO_EVENTS with no line
    /// live. `lines` is `Err` with the read's error when they didn't read
    /// on the head ([`record_and_lines`]), and then the key signs nothing
    /// (`LinesUnread`).
    pub fn due_with(
        &self,
        h: &EthHead,
        rules: &Rules,
        reading: &dyn EthReading,
        round: u32,
        now_ms: u64,
        lines: Result<&[chain_tx::eth_lines::ListedLine], &str>,
    ) -> Result<EthClaim, NotDue> {
        if !rules.eth_input() || rules.eth_input_frozen != 0 {
            return Err(NotDue::Off);
        }
        let f = reading.finalized().ok_or(NotDue::Nothing)?;
        if f.chain_id != rules.eth_chain_id {
            return Err(NotDue::OtherChain { reads: f.chain_id, rules: rules.eth_chain_id });
        }
        let number = to_sign(h, rules, f.number).ok_or(NotDue::Nothing)?;
        let head = reading.head(number).ok_or(NotDue::NotHeld { number })?;
        if head.number != number || head.timestamp <= h.timestamp {
            return Err(NotDue::NotHeld { number });
        }
        if head.timestamp >= rules.eth_known_until {
            return Err(NotDue::KnownUntil { number });
        }
        let ready = u128::from(head.timestamp) * 1_000 + u128::from(rules.eth_min_age_ms);
        if ready > u128::from(now_ms) {
            return Err(NotDue::TooYoung { number });
        }
        let events_root = match rules.eth_lines() {
            true => {
                let lines = lines.map_err(|why| NotDue::LinesUnread { number, why: why.to_owned() })?;
                events_root_of(h.number, number, reading, lines).ok_or(NotDue::LogsNotHeld {
                    number,
                    from: h.number.saturating_add(1),
                    to: number,
                })?
            }
            false => ei::no_events(),
        };
        let claim = EthClaim { head, events_root, round, source_class: f.class };
        match self.signed.get(&(number, round)) {
            Some(r) if *r != claim.attest_root() => Err(NotDue::OtherRoot { number, round }),
            _ => Ok(claim),
        }
    }

    /// Notes that own keys signed `claim`; rounds before `round - 1` are
    /// let go.
    pub fn signed(&mut self, claim: &EthClaim) {
        self.signed.entry((claim.head.number, claim.round)).or_insert_with(|| claim.attest_root());
        let keep = claim.round.saturating_sub(1);
        self.signed.retain(|(_, r), _| *r >= keep);
    }
}

/// The events root of a head `number` above head `h`, from `reading`'s logs
/// of the lines that are live (`fromBlock` above 0): NO_EVENTS when none is,
/// `None` until the reading holds every block of the range.
pub fn events_root_of(
    h: u64,
    number: u64,
    reading: &dyn EthReading,
    lines: &[chain_tx::eth_lines::ListedLine],
) -> Option<B32> {
    Some(chain_tx::eth_lines::root_of(&head_events(h, number, reading, lines)?))
}

/// The events of head `number` above head `h` (`eth_lines::events_of`),
/// with their accounts, from `reading`'s logs; `None` until it holds them.
pub fn head_events(
    h: u64,
    number: u64,
    reading: &dyn EthReading,
    lines: &[chain_tx::eth_lines::ListedLine],
) -> Option<Vec<(chain_tx::eth_lines::EthEvent, [u8; 20])>> {
    let accounts: Vec<[u8; 20]> = lines.iter().filter(|l| l.from_block > 0).map(|l| l.account).collect();
    if accounts.is_empty() {
        return Some(Vec::new());
    }
    let logs = reading.logs(h.checked_add(1)?, number, &accounts)?;
    Some(chain_tx::eth_lines::events_of(&logs, lines, h, number))
}

/// A head as a key reads it before it signs ([`record_and_lines`]): its
/// `EthInput`, and the lines on it or the read's error.
pub type HeadRead = (typed::EthInput, Result<Vec<chain_tx::eth_lines::ListedLine>, String>);

/// The head's `EthInput` and, under `rules` with lines (rule version 18),
/// the lines on it, both from one state, as a key reads them before it
/// signs. The lines are `Err` with the read's error when they don't read,
/// and the key then signs nothing ([`NotDue::LinesUnread`]). Before rule
/// version 18, an empty list.
pub fn record_and_lines(state: &dyn StateView, rules: &Rules) -> Option<HeadRead> {
    let record = chain_exec::eth::facts::eth_input(state).ok().flatten()?;
    let listed = match rules.eth_lines() {
        true => chain_exec::eth::lines::listed(state).map_err(|e| format!("{e:?}")),
        false => Ok(Vec::new()),
    };
    Some((record, listed))
}

/// The alert a committed head `committed` raises against this node's
/// reading: `Some` when the source holds a checked header of that number
/// whose hash differs, never a reason to hold or refuse a block. The hash
/// alone: the opening's head, `ethStart`, has no roots.
pub fn differs(committed: &EthHead, reading: &dyn EthReading) -> Option<String> {
    let own = reading.head(committed.number)?;
    (own.hash != committed.hash).then(|| {
        format!(
            "the chain committed Ethereum block {} as hash {}, this node reads hash {}",
            committed.number,
            chain_tx::hash::hex(&committed.hash),
            chain_tx::hash::hex(&own.hash)
        )
    })
}

/// The gossip check's answer for one message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Checked: into the pool, and forwarded.
    Accept,
    /// The same claim and key the pool holds: not forwarded again.
    Again,
    /// What this node's head or clock may not know yet, or a key's second
    /// root: dropped, never charged to the sender.
    Ignore(&'static str),
    /// Wrong on any head: charged to the sender.
    Reject(&'static str),
}

/// The gossip check of `m` before it is forwarded (module doc): the round
/// is one of `rounds` (the clock's UTC day, and the day next to it a
/// minute either side of midnight); the head passes the item's head rules
/// against this node's head `h` at `now_ms`, those this node's head or
/// clock may not know yet (frozen, the window, the head's timestamp, the
/// age) ignored, the rest (grid, ethKnownUntil, eventsRoot) refused; the
/// key is in Roster(round), `pubkey`; the pool holds no other claim of the
/// key for (number, round); and the signature verifies on its own.
#[allow(clippy::too_many_arguments)]
pub fn check(
    m: &EthAttestMsg,
    h: &EthHead,
    rules: &Rules,
    rounds: &[u32],
    now_ms: u64,
    pubkey: Option<&[u8; 48]>,
    pool: &EthPool,
    bls: &dyn Bls,
) -> Verdict {
    if !rules.eth_input() {
        return Verdict::Ignore("no Ethereum input in the rule set");
    }
    let c = &m.claim;
    if !rounds.contains(&c.round) {
        return Verdict::Ignore("another round than the clock's");
    }
    if let Err(r) = head_rules(&c.item(Vec::new(), [0; 96]), h, rules, now_ms) {
        return match r.detail {
            2 => Verdict::Reject("a block off the grid"),
            5 => Verdict::Reject("a block at or past ethKnownUntil"),
            7 => Verdict::Reject("events where the rule version has none"),
            _ => Verdict::Ignore("outside this node's window, or too young"),
        };
    }
    let Some(pk) = pubkey else { return Verdict::Ignore("a key not in the round's roster") };
    match pool.held(c.head.number, c.round, &m.key_id) {
        Some(held) if held == c => return Verdict::Again,
        Some(_) => return Verdict::Ignore("the key's second root for the pair"),
        None => {}
    }
    let digest = c.digest(&rules.network_id, rules.eth_chain_id);
    match bls.verify_counted(&digest, &[(pk, 1)], &m.signature) {
        Counted::Verifies => Verdict::Accept,
        _ => Verdict::Reject("a signature that does not verify"),
    }
}

/// How a signature went into the pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Added {
    New,
    /// The same claim and key again.
    Again,
    /// The key holds another claim for (number, round): ignored.
    OtherRoot,
    /// The pool is full.
    Full,
}

/// The roster of one round as the pick reads it: by keyId, its index,
/// weight, whether active, and public key.
#[derive(Debug)]
struct RosterIndex {
    round: u32,
    root: B32,
    n: u32,
    keys: BTreeMap<B32, (u32, u64, bool, [u8; 48])>,
}

/// A claim the pick may give: its number, the active weight its new keys
/// add, the claim, and the new keys' indices and signatures.
type Scored = (u64, u64, EthClaim, Vec<(u32, [u8; 96])>);

/// The checked head attestations this node holds (module doc).
#[derive(Debug, Default)]
pub struct EthPool {
    sigs: BTreeMap<EthClaim, BTreeMap<B32, [u8; 96]>>,
    by_key: BTreeMap<(u64, u32, B32), EthClaim>,
    count: usize,
    roster: Option<RosterIndex>,
}

impl EthPool {
    /// Adds key `key`'s signature of `claim`, checked by the caller.
    pub fn add(&mut self, claim: EthClaim, key: B32, sig: [u8; 96]) -> Added {
        match self.by_key.get(&(claim.head.number, claim.round, key)) {
            Some(c) if *c == claim => return Added::Again,
            Some(_) => return Added::OtherRoot,
            None => {}
        }
        if self.count >= MAX_SIGS {
            return Added::Full;
        }
        self.by_key.insert((claim.head.number, claim.round, key), claim);
        self.sigs.entry(claim).or_default().insert(key, sig);
        self.count += 1;
        Added::New
    }

    /// The claim key `key` gave the pool for (number, round), if any.
    pub fn held(&self, number: u64, round: u32, key: &B32) -> Option<&EthClaim> {
        self.by_key.get(&(number, round, *key))
    }

    /// Every signature held.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Lets go of every claim at or below head number `head` and of rounds
    /// before `round - 1`.
    pub fn prune(&mut self, head: u64, round: u32) {
        let keep = |c: &EthClaim| c.head.number > head && c.round >= round.saturating_sub(1);
        self.sigs.retain(|c, _| keep(c));
        self.by_key.retain(|_, c| keep(c));
        self.count = self.sigs.values().map(BTreeMap::len).sum();
    }

    fn remove(&mut self, claim: &EthClaim, key: &B32) {
        if let Some(m) = self.sigs.get_mut(claim) {
            if m.remove(key).is_some() {
                self.count -= 1;
            }
            if m.is_empty() {
                self.sigs.remove(claim);
            }
        }
        self.by_key.remove(&(claim.head.number, claim.round, *key));
    }

    fn roster_index(&mut self, view: &dyn StateView, lists: &dyn RosterLists, round: u32) -> Option<&RosterIndex> {
        let k = keys::roster(round);
        if !chain_state::records::exists(view, &k).ok()? {
            return None;
        }
        let r = typed::get::<typed::Roster, _>(view, &k).ok()?;
        let fresh = self.roster.as_ref().is_some_and(|x| x.round == round && x.root == r.roster_root);
        if !fresh {
            let n = lists.len(round).ok()?;
            let mut keys = BTreeMap::new();
            for i in 0..n {
                let e = lists.entry(round, i).ok()?;
                keys.insert(e.key_id, (i, e.weight, e.active, e.pubkey));
            }
            self.roster = Some(RosterIndex { round, root: r.roster_root, n, keys });
        }
        self.roster.as_ref()
    }

    /// The proposer's pick for a block of round `round` at `time_ms` on
    /// `view` (the block's state before SYSTEM): at most
    /// `ethAttestItemsMax` aggregates of claims whose head passes the
    /// item's head rules against the state's `EthInput.head`, each of the
    /// keys of Roster(round) new to its (number, round). One aggregate per
    /// (pair, root, sourceClass), the class being in the digest: for each
    /// pair the root with the most new weight over both classes, its
    /// heavier class first and its other class in a second item when both
    /// fit; the highest number first; given in ascending number.
    ///
    /// Each aggregate is checked against its keys before it is given out:
    /// one that fails has its signatures checked one by one, those that
    /// fail leave the pool, and the aggregate is made again of the rest.
    #[allow(clippy::too_many_arguments)]
    pub fn pick(
        &mut self,
        view: &dyn StateView,
        lists: &dyn RosterLists,
        rules: &Rules,
        round: u32,
        time_ms: u64,
        sums: &dyn SigSum,
        bls: &dyn Bls,
    ) -> Vec<EthHeadAttest> {
        let max = rules.eth_attest_items_max() as usize;
        if max == 0 {
            return Vec::new();
        }
        let Ok(Some(inp)) = chain_exec::eth::facts::eth_input(view) else { return Vec::new() };
        let h = rule_head(&inp);
        let claims: Vec<EthClaim> = self
            .sigs
            .keys()
            .filter(|c| c.round == round && head_rules(&c.item(Vec::new(), [0; 96]), &h, rules, time_ms).is_ok())
            .copied()
            .collect();
        if claims.is_empty() {
            return Vec::new();
        }
        let Some(index) = self.roster_index(view, lists, round) else { return Vec::new() };
        let n = index.n;
        let by_index: BTreeMap<u32, [u8; 48]> = index.keys.values().map(|v| (v.0, v.3)).collect();
        let key_of: BTreeMap<u32, B32> = index.keys.iter().map(|(k, v)| (v.0, *k)).collect();
        let entries = index.keys.clone();
        let mut scored: Vec<Scored> = Vec::new();
        for c in claims {
            let Some(sigs) = self.sigs.get(&c) else { continue };
            let signed = match typed::get::<EthRound, _>(view, &keys::eth_round(c.head.number, round)) {
                Ok(r) => r.signed,
                Err(_) => continue,
            };
            let mut weight = 0u64;
            let mut new: Vec<(u32, [u8; 96])> = Vec::new();
            for (key, sig) in sigs {
                let Some(&(i, w, active, _)) = entries.get(key) else { continue };
                if !participates(&signed, i) {
                    new.push((i, *sig));
                    weight = weight.saturating_add(if active { w } else { 0 });
                }
            }
            if !new.is_empty() {
                new.sort_by_key(|k| k.0);
                scored.push((c.head.number, weight, c, new));
            }
        }
        // Each pair's root with the most new weight over both classes (the
        // smallest root on a tie), its classes heaviest first.
        let mut by_pair: BTreeMap<u64, BTreeMap<B32, Vec<Scored>>> = BTreeMap::new();
        for x in scored {
            by_pair.entry(x.0).or_default().entry(x.2.attest_root()).or_default().push(x);
        }
        let mut chosen: Vec<Scored> = Vec::new();
        for (_, roots) in by_pair.into_iter().rev() {
            let total = |v: &[Scored]| v.iter().fold(0u64, |a, x| a.saturating_add(x.1));
            let best = roots.into_iter().fold(None::<(B32, Vec<Scored>)>, |best, (root, v)| match best {
                Some((r, b)) if total(&b) >= total(&v) => Some((r, b)),
                _ => Some((root, v)),
            });
            let Some((_, mut classes)) = best else { continue };
            classes.sort_by(|a, b| b.1.cmp(&a.1).then(a.2.cmp(&b.2)));
            chosen.extend(classes);
        }
        let network_id = rules.network_id;
        let mut out = Vec::new();
        for (_, _, c, mut keys) in chosen {
            if out.len() >= max {
                break;
            }
            let digest = c.digest(&network_id, rules.eth_chain_id);
            let aggregate_of = |keys: &[(u32, [u8; 96])]| -> Option<[u8; 96]> {
                let refs: Vec<&[u8; 96]> = keys.iter().map(|k| &k.1).collect();
                let agg = sums.sum(&refs)?;
                let pks: Vec<(&[u8; 48], u16)> =
                    keys.iter().filter_map(|k| by_index.get(&k.0)).map(|pk| (pk, 1)).collect();
                (pks.len() == keys.len() && bls.verify_counted(&digest, &pks, &agg) == Counted::Verifies).then_some(agg)
            };
            let aggregate = match aggregate_of(&keys) {
                Some(a) => a,
                None => {
                    let mut bad = Vec::new();
                    keys.retain(|(i, sig)| {
                        let good = by_index
                            .get(i)
                            .is_some_and(|pk| bls.verify_counted(&digest, &[(pk, 1)], sig) == Counted::Verifies);
                        if !good {
                            bad.extend(key_of.get(i).copied());
                        }
                        good
                    });
                    for k in bad {
                        self.remove(&c, &k);
                    }
                    let Some(a) = (!keys.is_empty()).then(|| aggregate_of(&keys)).flatten() else { continue };
                    a
                }
            };
            let Ok(signers) = participation_bits(n, keys.iter().map(|k| k.0)) else { continue };
            out.push(c.item(signers, aggregate));
        }
        out.sort_by_key(|i| i.head.number);
        out
    }
}

/// The node's Ethereum head pool, as the duties share it.
pub fn pool(shared: &Shared) -> std::sync::MutexGuard<'_, EthPool> {
    shared.eth_attests.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A committed head this node reads with another hash: the alert's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Differs {
    pub number: u64,
    /// The chain's hash.
    pub chain: B32,
    /// This node's reading.
    pub own: B32,
}

/// How often the duty looks for a block to sign.
pub const SIGN_EVERY_MS: u64 = 1_000;

/// An own attestation not on the head's chain is gossiped again after this
/// long: two Ethereum epochs.
pub const RESEND_MS: u64 = 768_000;

/// The most network messages one pass checks; the rest are ignored, never
/// charged: a key sends one a grid block and round.
pub const CHECK_PER_PASS: usize = 256;

/// A minute either side of midnight a message may name the round next to
/// the clock's.
pub const ROUND_SKEW_MS: u64 = 60_000;

/// The rounds a message may name at `now_ms`: the clock's UTC day, and a
/// minute either side of midnight the day next to it.
pub fn rounds_at(now_ms: u64) -> [u32; 2] {
    let round = u32::try_from(now_ms / DAY_MS).unwrap_or(u32::MAX);
    let into = now_ms % DAY_MS;
    if into < ROUND_SKEW_MS {
        [round.saturating_sub(1), round]
    } else if DAY_MS - into <= ROUND_SKEW_MS {
        [round, round.saturating_add(1)]
    } else {
        [round, round]
    }
}

/// Key `key`'s place in Roster(`round`) and its entry: a binary search by
/// keyId, the roster's order.
fn find_at(lists: &dyn RosterLists, round: u32, key: &B32) -> Option<(u32, chain_exec::consensus::RosterEntry)> {
    let (mut lo, mut hi) = (0u32, lists.len(round).ok()?);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let e = lists.entry(round, mid).ok()?;
        match e.key_id.cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return Some((mid, e)),
        }
    }
    None
}

/// The duty (module doc): the network's messages checked into the pool, and
/// this node's own keys' attestations signed, pooled and gossiped.
pub struct EthAttester {
    sched: Arc<Schedule>,
    reading: Arc<dyn EthReading>,
    signer: EthSigner,
    next_ms: u64,
    /// Own messages sent, by (number, round, key), with when last sent.
    sent: Sent,
    /// The head last seen, for the alert.
    last_head: Option<EthHead>,
    /// The last reason said for signing nothing, said once.
    said: Option<NotDue>,
    /// The last committed head said to be above this node's reading
    /// ([`committed_before`]).
    behind: Option<u64>,
    /// The alert's state: the committed head that differs from this
    /// node's reading, with both hashes, while it does ([`differs`]).
    pub view: Arc<std::sync::Mutex<Option<Differs>>>,
    /// Accepted, ignored and rejected messages.
    pub counts: (u64, u64, u64),
}

impl EthAttester {
    /// The duty, reading `reading` through [`Background`]: no Ethereum
    /// read runs on the driver's thread.
    pub fn new(sched: Arc<Schedule>, reading: Arc<dyn EthReading>) -> EthAttester {
        EthAttester {
            sched,
            reading: Background::spawn(reading),
            signer: EthSigner::default(),
            next_ms: 0,
            sent: BTreeMap::new(),
            last_head: None,
            said: None,
            behind: None,
            view: Arc::default(),
            counts: (0, 0, 0),
        }
    }

    fn rules_now(&self, now_ms: u64) -> Option<&Rules> {
        self.sched.rules_at(self.sched.slot_at_ms(now_ms)?)
    }

    /// The network's messages: decoded, checked against the head
    /// ([`check`]), the accepted into the pool; each verdict to the network.
    fn intake<S: Store + Send>(
        &mut self,
        cx: &mut Cx<'_, Engine<S, Peer>>,
        shared: &mut Shared,
        msgs: Vec<(Peer, AttestIn)>,
    ) {
        let now_ms = cx.now.ms;
        let rounds = rounds_at(now_ms);
        let rules = self.rules_now(now_ms).cloned();
        let chain = cx.chain;
        let verdicts: Vec<(Option<Ticket>, Gossip)> = chain
            .at_head(|parent, inp| {
                let state: &dyn StateView = parent.state;
                let head = chain_exec::eth::facts::eth_input(state).ok().flatten().map(|i| rule_head(&i));
                let lists = Committed::new(parent.state, inp.rosters);
                let mut pool = pool(shared);
                let mut out = Vec::with_capacity(msgs.len());
                for (i, (_, a)) in msgs.into_iter().enumerate() {
                    let (Some(rules), Some(h)) = (rules.as_ref(), head.as_ref()) else {
                        out.push((a.ticket, Gossip::Ignore));
                        continue;
                    };
                    if i >= CHECK_PER_PASS {
                        out.push((a.ticket, Gossip::Ignore));
                        continue;
                    }
                    let Some(m) = EthAttestMsg::decode(&a.bytes) else {
                        out.push((a.ticket, Gossip::Reject));
                        continue;
                    };
                    let pk = lists.find(m.claim.round, &m.key_id).ok().flatten().map(|e| e.pubkey);
                    let g = match check(&m, h, rules, &rounds, now_ms, pk.as_ref(), &pool, inp.bls) {
                        Verdict::Accept => {
                            pool.add(m.claim, m.key_id, m.signature);
                            Gossip::Accept
                        }
                        Verdict::Again | Verdict::Ignore(_) => Gossip::Ignore,
                        Verdict::Reject(_) => Gossip::Reject,
                    };
                    out.push((a.ticket, g));
                }
                out
            })
            .unwrap_or_default();
        for (t, g) in verdicts {
            match g {
                Gossip::Accept => self.counts.0 += 1,
                Gossip::Ignore => self.counts.1 += 1,
                Gossip::Reject => self.counts.2 += 1,
            }
            if let (Some(t), Some(net)) = (t, cx.net()) {
                net.verdict(t, g);
            }
        }
    }

    /// The head's `EthInput.head` and, for `at` = (number, round), each own
    /// key in Roster(round) whose bit for the pair is clear on the head.
    fn head_read<S: Store + Send>(
        cx: &Cx<'_, Engine<S, Peer>>,
        own: &[B32],
        at: Option<(u64, u32)>,
    ) -> Option<(typed::EthInput, Vec<B32>)> {
        cx.chain
            .at_head(|parent, inp| {
                let state: &dyn StateView = parent.state;
                let h = chain_exec::eth::facts::eth_input(state).ok().flatten()?;
                let Some((number, round)) = at else { return Some((h, Vec::new())) };
                let lists = Committed::new(parent.state, inp.rosters);
                let signed = typed::get::<EthRound, _>(state, &keys::eth_round(number, round)).ok()?.signed;
                let keys = own
                    .iter()
                    .filter(|k| find_at(&lists, round, k).is_some_and(|(i, _)| !participates(&signed, i)))
                    .copied()
                    .collect();
                Some((h, keys))
            })
            .ok()
            .flatten()
    }

    /// The head's record and, under `rules` with lines (rule version 18),
    /// the lines on it, from one state ([`record_and_lines`]).
    fn record_read<S: Store + Send>(cx: &Cx<'_, Engine<S, Peer>>, rules: &Rules) -> Option<HeadRead> {
        cx.chain.at_head(|parent, _| record_and_lines(parent.state, rules)).ok().flatten()
    }

    /// Signing (module doc), once a [`SIGN_EVERY_MS`] at most.
    fn sign_step<S: Store + Send>(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        let now = cx.now;
        let Some(rules) = self.rules_now(now.ms).cloned() else { return };
        if !rules.eth_input() {
            return;
        }
        let round = u32::try_from(now.ms / DAY_MS).unwrap_or(u32::MAX);
        let own: Vec<B32> = shared.signer.key_ids().copied().collect();
        // The head as the rules read it, signed through `due_on`: the duty
        // passes both through whole, so the tests of `record_and_lines`
        // and `due_on` cover what it signs.
        let Some(read) = Self::record_read(cx, &rules) else { return };
        let h = read.0.head;
        // The alert: a committed head that is not this node's reading. The
        // node keeps following and signing its own reading.
        // A head the reading doesn't hold yet is looked at again next pass
        // ([`Background`] reads it meanwhile).
        if self.last_head != Some(h) {
            if let Some(o) = self.reading.head(h.number) {
                self.last_head = Some(h);
                if let Some(why) = differs(&h, &*self.reading) {
                    tracing::warn!("chain: Ethereum head differs: {why}");
                }
                *self.view.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
                    (o.hash != h.hash).then_some(Differs { number: h.number, chain: h.hash, own: o.hash });
            }
        }
        pool(shared).prune(h.number, round);
        self.sent.retain(|(n, r, _), _| *n > h.number && *r >= round.saturating_sub(1));
        if !(now.may_sign && *cx.following() == Follow::Following) || own.is_empty() {
            return;
        }
        if let Some(line) = committed_before(&h, self.reading.finalized(), rules.eth_chain_id, &mut self.behind) {
            tracing::info!("{line}");
        }
        let due = self.signer.due_on(&read, &rules, &*self.reading, round, now.ms);
        let claim = match due {
            Ok(c) => c,
            Err(why) => {
                if self.said.as_ref() != Some(&why) {
                    match &why {
                        NotDue::Nothing | NotDue::TooYoung { .. } | NotDue::Off => {}
                        // The reading reads the block on its own thread, and the
                        // duty signs it on a later pass: said at debug level, once
                        // a block, so a stall is never silent.
                        NotDue::NotHeld { number } => tracing::debug!(
                            "chain: Ethereum block {number} not signed yet: this node's reading doesn't hold its \
                             checked header"
                        ),
                        NotDue::LogsNotHeld { number, from, to } => tracing::warn!(
                            "chain: the listed contracts' logs of Ethereum blocks {from} to {to} aren't readable here \
                             yet; this node signs nothing for block {number}"
                        ),
                        NotDue::LinesUnread { number, why: e } => tracing::warn!(
                            "chain: the listed contracts' lines don't read on this node's head ({e}); it signs \
                             nothing for Ethereum block {number} until they do"
                        ),
                        _ => tracing::warn!("chain: no Ethereum head signed: {why:?}"),
                    }
                    self.said = Some(why);
                }
                return;
            }
        };
        self.said = None;
        let Some((_, keys)) = Self::head_read(cx, &own, Some((claim.head.number, round))) else { return };
        let out = send(&mut self.sent, &mut self.signer, shared, &claim, rules.eth_chain_id, &keys, now.ms);
        if let Some(net) = cx.net() {
            for bytes in out {
                net.publish_eth_attest(bytes);
            }
        }
    }
}

/// Own messages sent, by (number, round, key), with when last sent.
type Sent = BTreeMap<(u64, u32, B32), (EthAttestMsg, u64)>;

/// The signing step's sends for `claim`, at `now_ms`, for `keys`, the own
/// keys of its round whose bit is clear on the head: each key not sent yet
/// signs it once, into the pool and `sent`; one sent at least
/// [`RESEND_MS`] ago goes again, the same bytes, never signed again. A key
/// whose signer refuses sends nothing. The messages to gossip.
fn send(
    sent: &mut Sent,
    signer: &mut EthSigner,
    shared: &Shared,
    claim: &EthClaim,
    chain_id: u64,
    keys: &[B32],
    now_ms: u64,
) -> Vec<Vec<u8>> {
    let (number, round) = (claim.head.number, claim.round);
    let mut out = Vec::new();
    let mut signed_any = false;
    for key in keys {
        if let Some((m, sent_ms)) = sent.get_mut(&(number, round, *key)) {
            // Signed already and not on the chain: again after a while.
            if now_ms >= sent_ms.saturating_add(RESEND_MS) {
                *sent_ms = now_ms;
                out.push(m.encode());
            }
            continue;
        }
        let Some(key_signer) = shared.signer.key(key) else { continue };
        match key_signer.sign_eth_head(&claim.sign(chain_id)) {
            Ok(signature) => {
                let m = EthAttestMsg { claim: *claim, key_id: *key, signature };
                pool(shared).add(*claim, *key, signature);
                sent.insert((number, round, *key), (m, now_ms));
                out.push(m.encode());
                signed_any = true;
            }
            Err(e) => tracing::warn!("chain: the chain signer refused an Ethereum head attestation: {}", e.0),
        }
    }
    if signed_any {
        signer.signed(claim);
        tracing::info!("chain: signed Ethereum block {number} in round {round}");
    }
    out
}

impl<S: Store + Send> Duty<Engine<S, Peer>> for EthAttester {
    fn due(&self, _now_ms: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        let msgs = cx.take_eth_attests();
        if !msgs.is_empty() {
            self.intake(cx, shared, msgs);
        }
        if cx.now.ms >= self.next_ms {
            self.next_ms = cx.now.ms.saturating_add(SIGN_EVERY_MS);
            self.sign_step(cx, shared);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NID: B32 = [0x25; 32];

    fn rules() -> Rules {
        Rules::eth_input_preview(NID, chain_tx::rules::EthStart::default())
    }

    fn head(number: u64, timestamp: u64) -> EthHead {
        EthHead { number, hash: [number as u8; 32], state_root: [1; 32], receipts_root: [2; 32], timestamp }
    }

    /// The reading says it is ready once a start, with how long it took,
    /// and again only after a time with no finalized block: never a poll.
    #[test]
    fn the_reading_says_ready_once_a_start_and_again_after_a_time_with_none() {
        let t0 = std::time::Instant::now();
        let at = |s: u64| t0 + std::time::Duration::from_secs(s);
        let f = |number: u64| Finalized { chain_id: 1, class: 2, number };
        let mut r = Readiness::new(t0);
        assert_eq!(r.note(None, at(1)), None);
        assert_eq!(
            r.note(Some(&f(64)), at(3)).as_deref(),
            Some("chain: Ethereum reading ready: finalized block 64, after 3 s")
        );
        assert_eq!(r.note(Some(&f(64)), at(4)), None);
        assert_eq!(r.note(Some(&f(96)), at(70)), None, "a new finalized block is no new start");
        assert_eq!(r.note(None, at(71)), None);
        assert_eq!(r.note(None, at(72)), None);
        assert_eq!(
            r.note(Some(&f(128)), at(80)).as_deref(),
            Some("chain: Ethereum reading ready: finalized block 128, after 9 s")
        );
    }

    /// A head committed above this node's reading is said once, on the
    /// configured chain only; a head at or below the reading never.
    #[test]
    fn a_head_committed_above_the_reading_is_said_once() {
        let f = |chain_id: u64, number: u64| Some(Finalized { chain_id, class: 2, number });
        let mut said = None;
        assert_eq!(committed_before(&head(4_192, 0), f(1, 4_192), 1, &mut said), None);
        assert_eq!(committed_before(&head(4_192, 0), None, 1, &mut said), None);
        assert_eq!(
            committed_before(&head(4_224, 0), f(1, 4_192), 1, &mut said).as_deref(),
            Some(
                "chain: the chain committed Ethereum head 4224 before this node read it final; this node's \
                 reading was at 4192"
            )
        );
        assert_eq!(committed_before(&head(4_224, 0), f(1, 4_192), 1, &mut said), None, "once a head");
        assert_eq!(committed_before(&head(4_224, 0), f(1, 4_224), 1, &mut said), None);
        assert!(committed_before(&head(4_256, 0), f(1, 4_224), 1, &mut said).is_some());
        assert_eq!(committed_before(&head(4_288, 0), f(5, 4_224), 1, &mut said), None, "another chain");
    }

    #[derive(Clone)]
    struct Reading {
        chain_id: u64,
        finalized: u64,
        heads: BTreeMap<u64, EthHead>,
    }

    impl EthReading for Reading {
        fn finalized(&self) -> Option<Finalized> {
            Some(Finalized { chain_id: self.chain_id, class: 2, number: self.finalized })
        }
        fn head(&self, number: u64) -> Option<EthHead> {
            self.heads.get(&number).copied()
        }
        fn logs(&self, _: u64, _: u64, _: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
            None
        }
    }

    #[test]
    fn a_message_round_trips_at_278_bytes() {
        let m = EthAttestMsg {
            claim: EthClaim {
                head: head(64, 1_700_000_000),
                events_root: ei::no_events(),
                round: 20_429,
                source_class: 1,
            },
            key_id: [7; 32],
            signature: [9; 96],
        };
        let b = m.encode();
        assert_eq!((b.len(), MSG_LEN), (278, 278));
        assert_eq!(EthAttestMsg::decode(&b), Some(m));
        let mut v2 = b.clone();
        v2[0] = 2;
        let mut class3 = b.clone();
        class3[149] = 3;
        let mut long = b.clone();
        long.push(0);
        for bad in [v2, class3, long, b[..277].to_vec(), Vec::new()] {
            assert_eq!(EthAttestMsg::decode(&bad), None);
        }
        // The claim signs chain-tx's digest of its fields.
        assert_eq!(
            m.claim.digest(&NID, 1),
            ei::attest_digest(&NID, 1, 20_429, &ei::attest_root(&m.claim.head.leaf(), &ei::no_events()), 1)
        );
        let s = m.claim.sign(1);
        assert_eq!((s.chain_id, s.round, s.attest_root, s.source_class), (1, 20_429, m.claim.attest_root(), 1));
    }

    #[test]
    fn a_key_signs_the_highest_final_grid_block_in_the_window() {
        let r = rules();
        let (g, w) = (u64::from(r.eth_grid_blocks), u64::from(r.eth_attest_window));
        assert_eq!((g, w), (32, 8));
        let h = head(1_000, 1_000);
        // The window: (1,000, (1,000 div 32 + 8) x 32] = (1,000, 1,248].
        assert_eq!(to_sign(&h, &r, 1_100), Some(1_088));
        assert_eq!(to_sign(&h, &r, 1_248), Some(1_248));
        assert_eq!(to_sign(&h, &r, 5_000), Some(1_248), "behind by more than the window: its top");
        assert_eq!(to_sign(&h, &r, 1_023), None, "no grid block above the head is final");
        assert_eq!(to_sign(&h, &r, 1_024), Some(1_024));
        let zero = Rules { eth_grid_blocks: 0, ..r };
        assert_eq!(to_sign(&h, &zero, 5_000), None);
    }

    /// A reading that also holds logs (rule version 18).
    struct WithLogs {
        inner: Reading,
        logs: Vec<chain_tx::eth_lines::Log>,
    }

    impl EthReading for WithLogs {
        fn finalized(&self) -> Option<Finalized> {
            self.inner.finalized()
        }
        fn head(&self, number: u64) -> Option<EthHead> {
            self.inner.head(number)
        }
        fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
            Some(
                self.logs
                    .iter()
                    .filter(|l| (from..=to).contains(&l.block_number) && accounts.contains(&l.account))
                    .cloned()
                    .collect(),
            )
        }
    }

    /// From rule version 18 a key's claim carries its head's events root,
    /// from its own reading's logs of the lines that are live; with no line
    /// live, NO_EVENTS; with no logs held, nothing signed.
    #[test]
    fn a_keys_claim_carries_its_heads_events() {
        use chain_tx::eth_lines::{events_of, root_of, EthLineRole, EventKind, ListedLine, Log};
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        assert_eq!((r.eth_attest_window, r.eth_grid_blocks), (1, 32));
        let h = head(1_024, 1_000);
        let now = 2_000 * 1_000 + u64::from(r.eth_min_age_ms);
        let mut inner = Reading { chain_id: 1, finalized: 1_100, heads: BTreeMap::new() };
        inner.heads.insert(1_056, head(1_056, 2_000));
        let k = EventKind::Consumed;
        let log = |b: u64| Log {
            account: [6; 20],
            block_number: b,
            log_index: 0,
            topics: vec![k.topic0()],
            data: vec![0; 128],
        };
        let reading = WithLogs { inner, logs: vec![log(1_030), log(1_056), log(1_057)] };
        let lines = [ListedLine {
            line: 1,
            account: [6; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            from_block: 1_025,
            end_block: 0,
        }];
        let c = EthSigner::default().due_with(&h, &r, &reading, 9, now, Ok(&lines)).unwrap();
        assert_eq!(c.head.number, 1_056);
        let want = root_of(&events_of(&reading.logs, &lines, 1_024, 1_056));
        assert_eq!(c.events_root, want);
        assert_ne!(want, ei::no_events());
        // No line live: NO_EVENTS.
        let listed = [ListedLine { from_block: 0, ..lines[0] }];
        assert_eq!(
            EthSigner::default().due_with(&h, &r, &reading, 9, now, Ok(&listed)).unwrap().events_root,
            ei::no_events()
        );
        // A reading without logs signs nothing for a live line.
        let bare = Reading { chain_id: 1, finalized: 1_100, heads: reading.inner.heads.clone() };
        assert_eq!(
            EthSigner::default().due_with(&h, &r, &bare, 9, now, Ok(&lines)),
            Err(NotDue::LogsNotHeld { number: 1_056, from: 1_025, to: 1_056 })
        );
    }

    /// A reading that holds no logs and notes the accounts each logs read
    /// asks for.
    struct Asked {
        inner: Reading,
        asked: std::sync::Mutex<Vec<Vec<[u8; 20]>>>,
    }

    impl EthReading for Asked {
        fn finalized(&self) -> Option<Finalized> {
            self.inner.finalized()
        }
        fn head(&self, number: u64) -> Option<EthHead> {
            self.inner.head(number)
        }
        fn logs(&self, _: u64, _: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
            self.asked.lock().unwrap().push(accounts.to_vec());
            Some(Vec::new())
        }
    }

    /// A head's logs are asked for the live lines' accounts alone (a line
    /// is live once its `fromBlock` is above 0): with lines listed and none
    /// live, the head is NO_EVENTS with no logs read, so a reading that
    /// holds none still signs it; with one live, its account alone is
    /// asked. The events themselves drop a line that isn't live in any
    /// case (`events_of`), so only the read shows it.
    #[test]
    fn a_heads_logs_are_read_for_the_live_lines_alone() {
        use chain_tx::eth_lines::{EthLineRole, ListedLine};
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        let h = head(1_024, 1_000);
        let now = 2_000 * 1_000 + u64::from(r.eth_min_age_ms);
        let mut inner = Reading { chain_id: 1, finalized: 1_100, heads: BTreeMap::new() };
        inner.heads.insert(1_056, head(1_056, 2_000));
        let listed = |line: u16, from_block: u64| ListedLine {
            line,
            account: [line as u8; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            from_block,
            end_block: 0,
        };
        let none_live = [listed(1, 0), listed(2, 0)];
        let c = EthSigner::default().due_with(&h, &r, &inner, 9, now, Ok(&none_live)).unwrap();
        assert_eq!((c.head.number, c.events_root), (1_056, ei::no_events()), "no logs held, none needed");
        let asked = Asked { inner, asked: Default::default() };
        let c = EthSigner::default().due_with(&h, &r, &asked, 9, now, Ok(&none_live)).unwrap();
        assert_eq!(c.events_root, ei::no_events());
        assert!(asked.asked.lock().unwrap().is_empty(), "no logs read with no line live");
        let one_live = [listed(1, 0), listed(2, 1_025)];
        let c = EthSigner::default().due_with(&h, &r, &asked, 9, now, Ok(&one_live)).unwrap();
        assert_eq!(c.events_root, ei::no_events());
        assert_eq!(*asked.asked.lock().unwrap(), vec![vec![[2; 20]]], "the live line's account alone");
    }

    /// The devnet's head stall (1 Dec): the duty reads through
    /// [`Background`], which passed no logs on, so once a line was live no
    /// node signed a head. Through Background the duty signs one head after
    /// another with live lines, each with its events root from the logs
    /// the inner reading holds; a reading whose logs fail gives
    /// `LogsNotHeld` for each head and nothing signed, never another root.
    #[test]
    fn heads_keep_coming_through_the_background_with_live_lines() {
        use chain_tx::eth_lines::{events_of, root_of, EthLineRole, EventKind, ListedLine, Log};
        let r = Rules::eth_lines_preview(NID, chain_tx::rules::EthStart::default());
        let k = EventKind::Consumed;
        let log = |b: u64| Log {
            account: [6; 20],
            block_number: b,
            log_index: 0,
            topics: vec![k.topic0()],
            data: vec![0; 128],
        };
        let lines = [ListedLine {
            line: 1,
            account: [6; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            from_block: 1_025,
            end_block: 0,
        }];
        let mut inner = Reading { chain_id: 1, finalized: 1_200, heads: BTreeMap::new() };
        for n in [1_056, 1_088, 1_120, 1_152] {
            inner.heads.insert(n, head(n, 1_000 + n));
        }
        let logs = vec![log(1_030), log(1_070), log(1_100), log(1_140)];
        let with = Arc::new(WithLogs { inner: inner.clone(), logs: logs.clone() });
        let bg = Background::spawn(with.clone());
        let signer = EthSigner::default();
        let mut h = head(1_024, 2_024);
        for want in [1_056, 1_088, 1_120, 1_152] {
            let now = (1_000 + want) * 1_000 + u64::from(r.eth_min_age_ms);
            // The first asks are read on the reading's own thread.
            until(&|| signer.due_with(&h, &r, &*bg, 9, now, Ok(&lines)).is_ok());
            let c = signer.due_with(&h, &r, &*bg, 9, now, Ok(&lines)).unwrap();
            assert_eq!(c.head.number, want);
            assert_eq!(c.events_root, root_of(&events_of(&logs, &lines, h.number, want)), "block {want}");
            h = c.head;
        }
        // Logs that fail: each head LogsNotHeld, nothing signed.
        let bare = Background::spawn(Arc::new(inner));
        let h = head(1_024, 2_024);
        let now = 2_056 * 1_000 + u64::from(r.eth_min_age_ms);
        until(&|| bare.head(1_056).is_some());
        for _ in 0..3 {
            assert_eq!(
                signer.due_with(&h, &r, &*bare, 9, now, Ok(&lines)),
                Err(NotDue::LogsNotHeld { number: 1_056, from: 1_025, to: 1_056 })
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    /// A key whose lines don't read on its head signs nothing for the head
    /// (`LinesUnread`), never NO_EVENTS: the head's record and its lines
    /// come from one state ([`record_and_lines`]), and a line record that
    /// doesn't decode leaves the lines unread, not empty. Read, they give
    /// the claim the live line's events.
    #[test]
    fn a_failed_lines_read_signs_nothing() {
        use chain_state::state::StateWrite;
        use chain_tx::eth_lines::{events_of, root_of, EthLineRole, EventKind, Log};
        let start = chain_tx::rules::EthStart { number: 1_024, hash: [5; 32], timestamp: 1_000 };
        let r = Rules::eth_lines_preview(NID, start);
        let mut st = chain_state::State::new();
        chain_exec::eth::head::open(&mut st, &r).unwrap();
        chain_exec::eth::lines::open(&mut st, &r).unwrap();
        let line = typed::EthLine {
            account: [6; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            state: 2,
            from_block: 1_025,
            ..typed::EthLine::default()
        };
        typed::put(&mut st, &keys::eth_line(1), &line).unwrap();
        let log = |b: u64| Log {
            account: [6; 20],
            block_number: b,
            log_index: 0,
            topics: vec![EventKind::Consumed.topic0()],
            data: vec![0; 128],
        };
        let mut inner = Reading { chain_id: r.eth_chain_id, finalized: 1_100, heads: BTreeMap::new() };
        inner.heads.insert(1_056, head(1_056, 2_000));
        let reading = WithLogs { inner, logs: vec![log(1_030), log(1_050)] };
        let now = 2_000 * 1_000 + u64::from(r.eth_min_age_ms);
        let signer = EthSigner::default();
        // The head as the duty reads it, signed through `due_on`, as the
        // duty signs.
        let read = record_and_lines(&st, &r).unwrap();
        let h = rule_head(&read.0);
        let lines = read.1.clone().unwrap();
        assert_eq!((h.number, lines.len(), lines[0].from_block), (1_024, 1, 1_025));
        let c = signer.due_on(&read, &r, &reading, 9, now).unwrap();
        assert_eq!(signer.due_with(&h, &r, &reading, 9, now, Ok(lines.as_slice())), Ok(c));
        let want = root_of(&events_of(&reading.logs, &lines, 1_024, 1_056));
        assert_eq!((c.head.number, c.events_root), (1_056, want));
        assert_ne!(want, ei::no_events());
        // `due` is given no lines, so it signs nothing under these rules.
        assert_eq!(
            signer.due(&h, &r, &reading, 9, now),
            Err(NotDue::LinesUnread { number: 1_056, why: "no lines given".into() })
        );
        // Line 2's record cut short: it doesn't decode, so the lines are
        // unread, and the key signs nothing for the head.
        typed::put(&mut st, &keys::eth_line(2), &typed::EthLine { account: [7; 20], ..line }).unwrap();
        let whole = st.get(&keys::eth_line(2)).unwrap().unwrap();
        st.set(&keys::eth_line(2), whole[..whole.len() - 1].to_vec()).unwrap();
        // The read's error goes with the refusal, for the node's warning.
        let unread = record_and_lines(&st, &r).unwrap();
        let why = unread.1.clone().expect_err("a line record that doesn't read leaves the lines unread");
        assert!(!why.is_empty());
        assert_eq!(signer.due_on(&unread, &r, &reading, 9, now), Err(NotDue::LinesUnread { number: 1_056, why }));
        // An empty list would have signed NO_EVENTS for the head: a wrong
        // root, which the key's latch would keep for the round.
        assert_eq!(signer.due_with(&h, &r, &reading, 9, now, Ok(&[])).unwrap().events_root, ei::no_events());
        // Before rule version 18 the record alone: no lines read.
        assert_eq!(record_and_lines(&st, &rules()).map(|(_, l)| l), Some(Ok(Vec::new())));
    }

    #[test]
    fn signing_follows_the_node_rules() {
        let r = rules();
        let h = head(1_000, 1_000);
        let now = 2_000 * 1_000 + u64::from(r.eth_min_age_ms);
        let mut reading = Reading { chain_id: 1, finalized: 1_100, heads: BTreeMap::new() };
        let s = EthSigner::default();
        assert_eq!(s.due(&h, &r, &reading, 9, now), Err(NotDue::NotHeld { number: 1_088 }));
        reading.heads.insert(1_088, head(1_088, 2_000));
        let c = s.due(&h, &r, &reading, 9, now).unwrap();
        assert_eq!((c.head.number, c.round, c.source_class, c.events_root), (1_088, 9, 2, ei::no_events()));
        assert_eq!(s.due(&h, &r, &reading, 9, now - 1), Err(NotDue::TooYoung { number: 1_088 }));
        let other = Reading { chain_id: 17_000, finalized: 1_100, heads: reading.heads.clone() };
        assert_eq!(s.due(&h, &r, &other, 9, now), Err(NotDue::OtherChain { reads: 17_000, rules: 1 }));
        let known = Rules { eth_known_until: 2_000, ..r.clone() };
        assert_eq!(s.due(&h, &known, &reading, 9, now), Err(NotDue::KnownUntil { number: 1_088 }));
        let frozen = Rules { eth_input_frozen: 1, ..r.clone() };
        assert_eq!(s.due(&h, &frozen, &reading, 9, now), Err(NotDue::Off));
        assert_eq!(s.due(&h, &rules_without_input(), &reading, 9, now), Err(NotDue::Off));
        assert_eq!(EthSigner::default().due(&h, &r, &NoReading, 9, now), Err(NotDue::Nothing));

        // One root a (number, round): the same claim again, another root
        // not; the next round signs again.
        let mut s = EthSigner::default();
        s.signed(&c);
        assert_eq!(s.due(&h, &r, &reading, 9, now), Ok(c));
        reading.heads.insert(1_088, EthHead { hash: [0xee; 32], ..head(1_088, 2_000) });
        assert_eq!(s.due(&h, &r, &reading, 9, now), Err(NotDue::OtherRoot { number: 1_088, round: 9 }));
        assert_eq!(s.due(&h, &r, &reading, 10, now).map(|c| c.head.hash), Ok([0xee; 32]));
    }

    /// Row 8's handle limits: before the input in any table.
    fn rules_without_input() -> Rules {
        Rules::handles_preview(NID)
    }

    #[test]
    fn a_committed_head_that_differs_is_an_alert() {
        let mut reading = Reading { chain_id: 1, finalized: 2_000, heads: BTreeMap::new() };
        let committed = head(1_088, 2_000);
        assert_eq!(differs(&committed, &reading), None, "not held: nothing to say");
        reading.heads.insert(1_088, committed);
        assert_eq!(differs(&committed, &reading), None);
        let opening = EthHead { state_root: [0; 32], receipts_root: [0; 32], ..committed };
        assert_eq!(differs(&opening, &reading), None, "the opening's head has no roots");
        reading.heads.insert(1_088, EthHead { hash: [0xee; 32], ..committed });
        assert!(differs(&committed, &reading).unwrap().contains("block 1088"));
    }

    #[test]
    fn the_gossip_check() {
        use ::keys::bls::SecretKey;
        use ::keys::chain_signer::ChainSigner;
        let r = rules();
        let bls = crate::bls::KeysBls::new();
        let sk = SecretKey::from_ikm(&[42; 32]).unwrap();
        let pk = sk.public_key().to_bytes();
        let dir = std::env::temp_dir().join(format!("chain-node-eth-attest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let signer = ChainSigner::open(&dir, sk, NID).unwrap();
        let h = head(1_000, 1_000);
        let now = 2_000 * 1_000 + u64::from(r.eth_min_age_ms);
        let c = EthClaim { head: head(1_088, 2_000), events_root: ei::no_events(), round: 9, source_class: 1 };
        let sign =
            |c: &EthClaim| signer.sign_eth_head(1, c.round, &c.attest_root(), c.source_class).unwrap().to_bytes();
        let m = EthAttestMsg { claim: c, key_id: [1; 32], signature: sign(&c) };
        let mut pool = EthPool::default();
        let at = |m: &EthAttestMsg, pool: &EthPool, now: u64, pk: Option<&[u8; 48]>| {
            check(m, &h, &r, &[9], now, pk, pool, &bls)
        };
        assert_eq!(at(&m, &pool, now, Some(&pk)), Verdict::Accept);
        assert_eq!(at(&m, &pool, now - 1, Some(&pk)), Verdict::Ignore("outside this node's window, or too young"));
        assert_eq!(at(&m, &pool, now, None), Verdict::Ignore("a key not in the round's roster"));
        let r10 = EthClaim { round: 10, ..c };
        assert_eq!(
            at(&EthAttestMsg { claim: r10, signature: sign(&r10), ..m }, &pool, now, Some(&pk)),
            Verdict::Ignore("another round than the clock's")
        );
        for (bad, why) in [
            (EthClaim { head: head(1_089, 2_000), ..c }, "a block off the grid"),
            (EthClaim { head: head(1_088, r.eth_known_until), ..c }, "a block at or past ethKnownUntil"),
            (EthClaim { events_root: [3; 32], ..c }, "events where the rule version has none"),
        ] {
            let later = now.max(bad.head.timestamp * 1_000 + u64::from(r.eth_min_age_ms));
            assert_eq!(
                at(&EthAttestMsg { claim: bad, signature: sign(&bad), ..m }, &pool, later, Some(&pk)),
                Verdict::Reject(why)
            );
        }
        assert_eq!(
            at(&EthAttestMsg { signature: sign(&EthClaim { source_class: 2, ..c }), ..m }, &pool, now, Some(&pk)),
            Verdict::Reject("a signature that does not verify")
        );
        assert_eq!(pool.add(c, [1; 32], m.signature), Added::New);
        assert_eq!(at(&m, &pool, now, Some(&pk)), Verdict::Again);
        let other = EthClaim { head: EthHead { hash: [0xee; 32], ..c.head }, ..c };
        assert_eq!(
            at(&EthAttestMsg { claim: other, signature: sign(&other), ..m }, &pool, now, Some(&pk)),
            Verdict::Ignore("the key's second root for the pair")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    use crate::driver::duties::{KeySigner, SignRefused, Signature, Signer};

    /// A key's signer that counts what it signs (its signature is its key
    /// id, repeated), or refuses.
    struct CountKey {
        id: B32,
        refuse: bool,
        signed: Arc<std::sync::atomic::AtomicUsize>,
    }

    impl KeySigner for CountKey {
        fn key_id(&self) -> B32 {
            self.id
        }
        fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
            Err(SignRefused("no randao here".into()))
        }
        fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
            Err(SignRefused("no proposal here".into()))
        }
        fn sign_vote(&self, _: &crate::sm::forkchoice::ChainVote) -> Result<Signature, SignRefused> {
            Err(SignRefused("no vote here".into()))
        }
        fn sign_eth_head(&self, _: &EthAttestSign) -> Result<Signature, SignRefused> {
            if self.refuse {
                return Err(SignRefused("refused".into()));
            }
            self.signed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut s = [0; 96];
            for c in s.chunks_mut(32) {
                c.copy_from_slice(&self.id);
            }
            Ok(s)
        }
    }

    /// A source whose every read waits until it is opened, however long,
    /// as a deep link to the anchor does; its final block is 3,000.
    struct Slow {
        open: std::sync::Mutex<bool>,
        cv: std::sync::Condvar,
    }

    impl Slow {
        fn closed() -> Arc<Slow> {
            Arc::new(Slow { open: std::sync::Mutex::new(false), cv: std::sync::Condvar::new() })
        }
        fn wait_open(&self) {
            let mut open = self.open.lock().unwrap();
            while !*open {
                open = self.cv.wait(open).unwrap();
            }
        }
        fn open(&self) {
            *self.open.lock().unwrap() = true;
            self.cv.notify_all();
        }
    }

    impl EthReading for Slow {
        fn finalized(&self) -> Option<Finalized> {
            self.wait_open();
            Some(Finalized { chain_id: 7, class: 2, number: 3_000 })
        }
        fn head(&self, number: u64) -> Option<EthHead> {
            self.wait_open();
            (number <= 3_000).then(|| head(number, 1_000 + number))
        }
        fn logs(&self, _: u64, to: u64, _: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
            self.wait_open();
            (to <= 3_000).then(Vec::new)
        }
    }

    /// Polls `f` every 10 ms until it holds; fails after 10 s.
    fn until(f: &dyn Fn() -> bool) {
        let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !f() {
            assert!(std::time::Instant::now() < end, "not within 10 s");
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// [`Background`]: the driver's reads never wait on the source. A head
    /// not read yet is `None` and is read on the reading's own thread,
    /// which gives the finalized block too and ends once the reading is
    /// dropped.
    #[test]
    fn the_reading_never_waits_on_its_source() {
        use std::time::{Duration, Instant};
        let slow = Slow::closed();
        let bg = Background::spawn(slow.clone());
        let t = Instant::now();
        assert_eq!(bg.finalized(), None, "not read yet");
        assert_eq!(bg.head(64), None);
        assert_eq!(bg.head(64), None, "still being read");
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!((bg.finalized(), bg.head(64)), (None, None), "the source still holds its reads");
        assert!(t.elapsed() < Duration::from_millis(1_000), "the reads didn't wait on the source");
        slow.open();
        until(&|| bg.finalized().is_some());
        assert_eq!(bg.finalized(), Some(Finalized { chain_id: 7, class: 2, number: 3_000 }));
        until(&|| bg.head(64).is_some());
        assert_eq!(bg.head(64), Some(head(64, 1_064)));
        assert_eq!(bg.head(3_001), None, "above the source's final block");
        // Logs too: asked, read on the thread, then held.
        until(&|| bg.logs(65, 96, &[[6; 20]]).is_some());
        assert_eq!(bg.logs(65, 96, &[[6; 20]]), Some(Vec::new()));
        assert_eq!(bg.logs(2_990, 3_010, &[[6; 20]]), None, "above the source's final block");
        drop(bg);
        until(&|| Arc::strong_count(&slow) == 1);
    }

    /// The duty never reads Ethereum on the driver's thread: whatever
    /// reading it is given, [`EthAttester::new`] reads it through
    /// [`Background`], so a source that holds every read for minutes holds
    /// none of the duty's (which `sign_step` and the alert make on the
    /// driver's thread, between blocks).
    #[test]
    fn the_duty_never_reads_ethereum_on_the_drivers_thread() {
        use std::time::{Duration, Instant};
        let slow = Slow::closed();
        let entry0 = chain_tx::schedule::Entry::new(1, Vec::new(), 0, 0);
        let duty = EthAttester::new(Arc::new(Schedule::new(vec![entry0], NID)), slow.clone());
        let t = Instant::now();
        for n in [64, 96, 128] {
            assert_eq!(duty.reading.head(n), None);
            assert_eq!(duty.reading.finalized(), None);
        }
        assert!(t.elapsed() < Duration::from_millis(1_000), "a read waited on the source");
        slow.open();
        until(&|| duty.reading.head(96).is_some());
        drop(duty);
        until(&|| Arc::strong_count(&slow) == 1);
    }

    /// The duty's sends (`send`): each own key of the round signs the claim
    /// once, into the pool, and gossips it; nothing goes again before
    /// RESEND_MS, then the same bytes go, signed no second time, and the
    /// wait starts again. A key whose signer refuses, and a key that isn't
    /// the node's, send nothing. The node notes the root it signed for the
    /// (number, round).
    #[test]
    fn the_duty_signs_once_a_key_and_sends_again_after_a_while() {
        let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let ids = [[0xa1; 32], [0xa2; 32], [0xa3; 32], [0xa4; 32]];
        let own: Vec<Box<dyn KeySigner>> = ids[..3]
            .iter()
            .enumerate()
            .map(|(i, id)| Box::new(CountKey { id: *id, refuse: i == 2, signed: count.clone() }) as Box<dyn KeySigner>)
            .collect();
        let shared = Shared { signer: Signer::new(own), ..Shared::default() };
        let (mut sent, mut signer) = (Sent::new(), EthSigner::default());
        let claim = EthClaim { head: head(1_088, 2_000), events_root: ei::no_events(), round: 9, source_class: 2 };
        let t = 9 * DAY_MS + 3_000_000;
        let mut at = |ms: u64| send(&mut sent, &mut signer, &shared, &claim, 652_913, &ids, ms);
        let first = at(t);
        assert_eq!(first.len(), 2, "the refusing key and the key that isn't the node's send nothing");
        let got: Vec<(EthClaim, B32, [u8; 96])> =
            first.iter().map(|b| EthAttestMsg::decode(b).map(|m| (m.claim, m.key_id, m.signature)).unwrap()).collect();
        assert_eq!(got, vec![(claim, ids[0], [0xa1; 96]), (claim, ids[1], [0xa2; 96])]);
        assert!(at(t + 1_000).is_empty(), "sent, and not yet due again");
        assert!(at(t + RESEND_MS - 1).is_empty());
        assert_eq!(at(t + RESEND_MS), first, "the same bytes again");
        assert!(at(t + RESEND_MS + 1).is_empty(), "the wait starts again at the resend");
        assert_eq!(at(t + 2 * RESEND_MS), first);
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 2, "each own key signed once");
        let p = pool(&shared);
        assert_eq!((p.len(), p.held(1_088, 9, &ids[0]), p.held(1_088, 9, &ids[2])), (2, Some(&claim), None));
        drop(p);
        assert_eq!(signer.signed.get(&(1_088, 9)), Some(&claim.attest_root()));
        assert_eq!(sent.len(), 2);
    }

    #[test]
    fn the_pool_keeps_one_claim_a_key_and_pair() {
        let mut p = EthPool::default();
        let c = EthClaim { head: head(1_088, 2_000), events_root: ei::no_events(), round: 9, source_class: 1 };
        let other = EthClaim { head: EthHead { hash: [0xee; 32], ..c.head }, ..c };
        assert_eq!(p.add(c, [1; 32], [1; 96]), Added::New);
        assert_eq!(p.add(c, [1; 32], [1; 96]), Added::Again);
        assert_eq!(p.add(other, [1; 32], [2; 96]), Added::OtherRoot);
        assert_eq!(p.add(EthClaim { source_class: 2, ..c }, [1; 32], [2; 96]), Added::OtherRoot);
        assert_eq!(p.add(other, [2; 32], [2; 96]), Added::New);
        assert_eq!(p.add(EthClaim { round: 10, ..other }, [1; 32], [3; 96]), Added::New, "another round");
        assert_eq!((p.len(), p.held(1_088, 9, &[1; 32])), (3, Some(&c)));
        p.prune(1_000, 10);
        assert_eq!(p.len(), 3, "round 9 is the round before 10");
        p.prune(1_000, 11);
        assert_eq!(p.len(), 1);
        p.prune(1_088, 11);
        assert!(p.is_empty());
    }

    /// Four keys of a round's roster, weighing 40, 30, 20 and 10 by roster
    /// index, each with its own signer (real BLS).
    struct Four {
        entries: Vec<chain_exec::consensus::RosterEntry>,
        signers: Vec<::keys::chain_signer::ChainSigner>,
    }

    impl RosterLists for Four {
        fn len(&self, _: u32) -> Result<u32, chain_exec::ExecError> {
            Ok(4)
        }
        fn entry(&self, _: u32, i: u32) -> Result<chain_exec::consensus::RosterEntry, chain_exec::ExecError> {
            Ok(self.entries[i as usize])
        }
    }

    fn four(dir: &std::path::Path) -> Four {
        let mut ks: Vec<(chain_exec::consensus::RosterEntry, ::keys::chain_signer::ChainSigner)> = (0..4u8)
            .map(|i| {
                let sk = ::keys::bls::SecretKey::from_ikm(&[i + 11; 32]).unwrap();
                let pubkey = sk.public_key().to_bytes();
                let d = dir.join(format!("key-{i}"));
                std::fs::create_dir_all(&d).unwrap();
                let entry = chain_exec::consensus::RosterEntry {
                    key_id: ::keys::digests::key_id(&pubkey),
                    pubkey,
                    account: [i; 32],
                    weight: 0,
                    first: false,
                    active: true,
                };
                (entry, ::keys::chain_signer::ChainSigner::open(&d, sk, NID).unwrap())
            })
            .collect();
        ks.sort_by_key(|k| k.0.key_id);
        let (mut entries, signers): (Vec<_>, Vec<_>) = ks.into_iter().unzip();
        for (e, w) in entries.iter_mut().zip([40, 30, 20, 10]) {
            e.weight = w;
        }
        Four { entries, signers }
    }

    /// The proposer's pick on a state with the input open (no row needed:
    /// the preview's rules): one aggregate per (pair, root, sourceClass),
    /// each pair's root with the most new weight over both classes, its
    /// heavier class first and its other class in a second item when both
    /// fit; the highest number first, given in ascending number; keys the
    /// pair already holds left out; a bad signature in an aggregate costs
    /// its key alone.
    #[test]
    fn the_proposers_pick() {
        let dir = std::env::temp_dir().join(format!("chain-node-eth-pick-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = four(&dir);
        let start = chain_tx::rules::EthStart { number: 1_000, hash: [5; 32], timestamp: 1_000 };
        let r = Rules::eth_input_preview(NID, start);
        let mut st = chain_state::State::new();
        chain_exec::eth::head::open(&mut st, &r).unwrap();
        // W and X of 200: the four keys' 100 never pass the bar, so no head
        // commits and every pick below stays in the window.
        let roster = typed::Roster { roster_root: [1; 32], keys: 4, accounts: 4, w: 200, x: 200, ..Default::default() };
        typed::put(&mut st, &keys::roster(9), &roster).unwrap();
        // On round 9's day (check 3), every head old enough.
        let now = 9 * DAY_MS + 3_000_000;
        let claim =
            |h: EthHead, class: u8| EthClaim { head: h, events_root: ei::no_events(), round: 9, source_class: class };
        let a1 = claim(head(1_088, 2_000), 1);
        let a2 = claim(head(1_088, 2_000), 2);
        let b1 = claim(EthHead { hash: [0xee; 32], ..head(1_088, 2_000) }, 1);
        let c1 = claim(head(1_056, 1_900), 1);
        let sign = |i: usize, c: &EthClaim| {
            f.signers[i].sign_eth_head(1, c.round, &c.attest_root(), c.source_class).unwrap().to_bytes()
        };
        let key = |i: usize| f.entries[i].key_id;
        let mut pool = EthPool::default();
        for (i, c) in [(0, a1), (1, a2), (2, b1), (3, c1)] {
            assert_eq!(pool.add(c, key(i), sign(i, &c)), Added::New);
        }
        let bls = crate::bls::KeysBls::new();
        let sums = crate::bls::KeysSigSum;
        let pick = |pool: &mut EthPool, st: &chain_state::State| pool.pick(st, &f, &r, 9, now, &sums, &bls);
        let bits = |i: &EthHeadAttest| i.signers.clone();
        // Pair 1,088: root A (40 in class 1, 30 in class 2) over root B (20):
        // both of A's classes, the heavier first; no room for pair 1,056.
        let got = pick(&mut pool, &st);
        assert_eq!(got.len(), 2);
        assert_eq!((got[0].head, got[0].source_class, bits(&got[0])), (a1.head, 1, vec![0b0001]));
        assert_eq!((got[1].head, got[1].source_class, bits(&got[1])), (a2.head, 2, vec![0b0010]));
        // Each item is one the chain takes: its aggregate verifies.
        let p = chain_exec::Params::new(r.clone());
        let cx = chain_exec::attest::AttestCx { params: &p, time_ms: now, bls: &bls, rosters: &f };
        let mut o = chain_state::Overlay::new(&st);
        let ran = chain_exec::eth::head::apply_items(&mut o, &got, &cx).unwrap().unwrap();
        assert_eq!(ran.items.iter().map(|i| i.added).collect::<Vec<_>>(), [40, 30]);
        let diff = o.into_diff();
        st.apply(&diff).unwrap();
        // With keys 0 and 1 counted, pair 1,088's new weight is B's 20: then
        // pair 1,056's C; given in ascending number.
        let got = pick(&mut pool, &st);
        assert_eq!(
            got.iter().map(|i| (i.head.number, i.head.hash, bits(i))).collect::<Vec<_>>(),
            [(1_056, c1.head.hash, vec![0b1000]), (1_088, b1.head.hash, vec![0b0100])]
        );
        // A bad signature in the pool costs its key alone: key 3's next
        // claim at 1,120 with key 2's signature over it.
        let d1 = claim(head(1_120, 2_050), 1);
        let mut bad = EthPool::default();
        assert_eq!(bad.add(d1, key(2), sign(2, &d1)), Added::New);
        assert_eq!(bad.add(d1, key(3), sign(2, &d1)), Added::New);
        let got = pick(&mut bad, &st);
        assert_eq!(got.iter().map(|i| (i.head.number, bits(i))).collect::<Vec<_>>(), [(1_120, vec![0b0100])]);
        assert_eq!(bad.held(1_120, 9, &key(3)), None, "the bad signature left the pool");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The devnet's head stall seen from the network (1 Dec): four keys,
    /// a line live, one node's logs failing. That node signs nothing for
    /// the head (`LogsNotHeld`), never another root; the other three, each
    /// through its own [`Background`], sign the same events root from
    /// their logs; the proposer's pick carries their aggregate, and the
    /// chain commits the head with their 90 of 100.
    #[test]
    fn a_node_whose_logs_fail_signs_nothing_and_the_others_commit() {
        use chain_tx::eth_lines::{events_of, root_of, EthLineRole, EventKind, ListedLine, Log};
        let dir = std::env::temp_dir().join(format!("chain-node-eth-logs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let f = four(&dir);
        let start = chain_tx::rules::EthStart { number: 1_024, hash: [5; 32], timestamp: 1_000 };
        let r = Rules::eth_lines_preview(NID, start);
        let mut st = chain_state::State::new();
        chain_exec::eth::head::open(&mut st, &r).unwrap();
        chain_exec::eth::lines::open(&mut st, &r).unwrap();
        let roster = typed::Roster { roster_root: [1; 32], keys: 4, accounts: 4, w: 100, x: 100, ..Default::default() };
        typed::put(&mut st, &keys::roster(9), &roster).unwrap();
        let now = 9 * DAY_MS + 3_000_000;
        let h = rule_head(&chain_exec::eth::facts::eth_input(&st).unwrap().unwrap());
        assert_eq!(h.number, 1_024);
        let k = EventKind::Consumed;
        let log = |b: u64| Log {
            account: [6; 20],
            block_number: b,
            log_index: 0,
            topics: vec![k.topic0()],
            data: vec![0; 128],
        };
        let lines = [ListedLine {
            line: 1,
            account: [6; 20],
            role: EthLineRole::CONSUMPTION_REGISTER,
            from_block: 1_025,
            end_block: 0,
        }];
        let mut inner = Reading { chain_id: r.eth_chain_id, finalized: 1_100, heads: BTreeMap::new() };
        inner.heads.insert(1_056, head(1_056, 2_000));
        let logs = vec![log(1_030), log(1_050)];
        let readings: Vec<Arc<dyn EthReading>> = (0..4)
            .map(|i| match i {
                3 => Background::spawn(Arc::new(inner.clone())),
                _ => Background::spawn(Arc::new(WithLogs { inner: inner.clone(), logs: logs.clone() })),
            })
            .collect();
        let signer = EthSigner::default();
        let claims: Vec<EthClaim> = readings[..3]
            .iter()
            .map(|rd| {
                until(&|| signer.due_with(&h, &r, &**rd, 9, now, Ok(&lines)).is_ok());
                signer.due_with(&h, &r, &**rd, 9, now, Ok(&lines)).unwrap()
            })
            .collect();
        let want = root_of(&events_of(&logs, &lines, 1_024, 1_056));
        assert_ne!(want, ei::no_events());
        assert!(claims.iter().all(|c| c.head.number == 1_056 && c.events_root == want && *c == claims[0]));
        until(&|| readings[3].head(1_056).is_some());
        assert_eq!(
            signer.due_with(&h, &r, &*readings[3], 9, now, Ok(&lines)),
            Err(NotDue::LogsNotHeld { number: 1_056, from: 1_025, to: 1_056 })
        );
        let mut pool = EthPool::default();
        for (i, c) in claims.iter().enumerate() {
            let sig = f.signers[i].sign_eth_head(1, c.round, &c.attest_root(), c.source_class).unwrap().to_bytes();
            assert_eq!(pool.add(*c, f.entries[i].key_id, sig), Added::New);
        }
        let bls = crate::bls::KeysBls::new();
        let sums = crate::bls::KeysSigSum;
        let got = pool.pick(&st, &f, &r, 9, now, &sums, &bls);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].head.number, got[0].events_root, got[0].signers.clone()), (1_056, want, vec![0b0111]));
        let p = chain_exec::Params::new(r.clone());
        let cx = chain_exec::attest::AttestCx { params: &p, time_ms: now, bls: &bls, rosters: &f };
        let mut o = chain_state::Overlay::new(&st);
        let ran = chain_exec::eth::head::apply_items(&mut o, &got, &cx).unwrap().unwrap();
        assert_eq!(ran.items.iter().map(|i| i.added).sum::<u64>(), 90);
        assert!(ran.items.iter().any(|i| i.committed), "the three commit the head: {ran:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
