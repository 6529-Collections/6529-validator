//! The shell's logic: what it does with a list, a head, a tick, a pick and
//! an own item, around the two machines ([`Mempool`] for transactions,
//! [`Pools`] for AUTH and FAULTS items) and own.log. It judges through
//! [`AtNext`], the head at this validator's next slot: the driver's port
//! gives the engine's head through chain-block's frame, and tests give a
//! stand-in.
//!
//! **Transactions.** A copy is decoded (1.5's steps 1 to 6 and its
//! namespace) and judged admissible but for the nonce, after the lower
//! nonces the mempool holds in its namespace, each at its highest-ranked
//! version, in nonce order (6.5's entry). The mempool decides the rest. A
//! re-judging the mempool asks for ([`MEffect::Rejudge`]) walks the
//! namespace's held nonces above the one that changed in the same order.
//!
//! **A head.** Its new blocks' AUTH and FAULTS items and own transactions
//! are marked first: the pools drop the items, and own.log records each
//! own transaction a block holds. Then every held transaction is judged
//! again at the new head, and the mempool takes the namespaces' nexts, the
//! base fees, the slot and the rule values. Then every held pool item is
//! judged again, and the pools drop what failed. Last, the items and
//! transactions of the blocks the head move took off the chain are offered
//! again: pool items from [`Origin::Block`], transactions as from a chosen
//! peer, and own ones as own, held again if they pass.
//!
//! **Publishing.** Whatever either machine holds anew goes out once, the
//! shell's own lists packed within the topic's caps ([`Shell::take_lists`]).
//! A received list of transactions only that brought every item in it, each
//! the first copy this node took and all held after it, is Accept
//! ([`ListVerdict::Accept`]): gossipsub forwards it whole, which is 6.5's
//! forwarding of each item, and the shell leaves out of its own lists what
//! the list brought. Any other list is Ignore, one with an AUTH or FAULTS
//! item always in rc.20, and the shell's own lists carry what it brought.
//! Before rc.20 every list was Ignore, and a one-item list packed again is
//! the same bytes, which gossipsub refused as a duplicate: a transaction
//! alone in its list never passed the first node.
//!
//! **Own transactions** are written to own.log before they go out.
//! [`Shell::resend`] offers again, after a restart, every own transaction
//! own.log shows held. The shell runs it at each head and tick until each
//! has been taken or refused for good: one that can't be judged yet stays
//! held and waits for the next.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use chain_tx::codes::{
    Reject, AUTH_NO_TDH, AUTH_POP, BAD_SIGNATURE, KEY_BARRED, KEY_CHANGED, KEY_NAMED, NONCANONICAL_SIGNATURE,
    PENDING_CAP,
};
use chain_tx::consensus::{decode_auth_item_under, AuthItem};
use chain_tx::hash::{keccak256, B32};
use chain_tx::mempool::window_check;
use chain_tx::rules::{Rules, SECTION_AUTH, SECTION_FAULTS, SECTION_TXS};

use super::items::{self, Kind, ListRefused};
use super::own_log::{Opened, OwnLog, OwnLogError};
use super::{Added, Cap, OwnEvent, OwnState, OwnTx, Picked, Refused, Room, UNSAVED_WORDS};
use crate::sm::mempool::pools::{self, Item, Origin, Pools};
use crate::sm::mempool::{
    key_epoch, Budget, Cfg, Dropped, Effect as MEffect, Event as MEvent, Head, Mempool, Namespace, Rules as MRules,
    Source, Tx,
};

/// The head at this validator's next slot, as the shell judges against it.
/// Each verdict is `None` when the head can't be judged now, for an input
/// this node lacks; the shell then leaves what it holds as it is and
/// refuses nothing new for it.
pub trait AtNext {
    /// The next slot's start time.
    fn slot_ms(&self) -> u64;
    /// The rule set in force at the next slot.
    fn rules(&self) -> &Rules;
    /// TXS's base fees at the next slot: bytes (b1) and RU (b2).
    fn base_fees(&self) -> (u128, u128);
    /// A SignedTx's envelope: 1.5's steps 1 to 6, its txId, and its
    /// namespace, which reads whether its principal is a shared account.
    fn envelope(&self, signed_tx: &[u8]) -> Option<Result<Tx, Reject>>;
    /// A namespace's next nonce.
    fn next_nonce(&self, ns: &Namespace) -> Option<u64>;
    /// Admissible but for the nonce (1.5), after `lower`: SignedTxs of the
    /// namespace's lower held nonces, in nonce order, each kept as it
    /// executes.
    fn admit(&self, lower: &[&[u8]], signed_tx: &[u8]) -> Option<Result<(), Reject>>;
    /// 8.1's checks on an AUTH item, as a block's first.
    fn auth(&self, item: &[u8]) -> Option<Result<(), Reject>>;
    /// A pool's first look at an AUTH item: its cheapest checks, a few
    /// state reads and no signature (chain-exec's `auth::check_account`:
    /// check 1, check 2's count, checks 6 to 10). What it refuses,
    /// [`AtNext::auth`] refuses too. By default it refuses nothing, and
    /// [`AtNext::auth`] decides.
    fn auth_first(&self, item: &[u8]) -> Option<Result<(), Reject>> {
        let _ = item;
        Some(Ok(()))
    }
    /// 8.5's checks on a FAULTS item, as a block's first.
    fn fault(&self, item: &[u8]) -> Option<Result<(), Reject>>;
    /// A block's AUTH, FAULTS and TXS items, run in that order, each after
    /// the ones before it that pass: whether each passes. An item whose run
    /// stops fails alone; `None` only when the block's FAULTS context
    /// can't be built.
    fn in_order(&self, auth: &[&[u8]], faults: &[&[u8]], txs: &[&[u8]]) -> Option<[Vec<bool>; 3]>;
    /// The pools now hold the AUTH or FAULTS item `id`, `item` its section
    /// bytes: the port keeps its PoP answers while it is held
    /// (`shell::sigs`). Nothing by default.
    fn held(&self, kind: Kind, id: &B32, item: &[u8]) {
        let _ = (kind, id, item);
    }
}

/// The PoP checks a peer's AUTH items may cost at once: a token bucket's
/// burst, two items of 16 keys. An item that reaches its signatures costs
/// a check a key, and one naming no key one, for its recovery; one its
/// first look refuses costs one, or two for check 9 or 10 (the pools'
/// flood analysis).
pub const PEER_BURST: u32 = 32;

/// A peer this node hasn't heard from starts with this many checks, not a
/// full bucket, so new peer IDs buy little.
pub const PEER_START: u32 = 8;

/// The bucket refills one check every this many protocol milliseconds,
/// a check a second, so no common instant renews every peer's budget.
pub const PEER_REFILL_MS: u64 = 1_000;

/// All peers' PoP checks in one slot, about a second's work, whatever the
/// number of peers. Peers that called this node (inbound) share at most
/// half; the rest is kept for the peers it chose. Past its share a peer's
/// AUTH items wait for the next slot. Only items that pass their first
/// look spend it.
pub const SLOT_POPS: u32 = 1_024;

/// PoP checks in one of the driver's passes, about 50 ms, so the duties of
/// the next pass are never later than that. Past it items wait, in order,
/// for the next pass that takes lists or ticks.
pub const PASS_POPS: u32 = 48;

/// AUTH items' first looks in one pass, a few reads each: past it items
/// wait for a later pass.
pub const PASS_LOOKS: u32 = 128;

/// AUTH items waiting for a later pass, inbound peers' at most half; past
/// it they are left unjudged.
pub const WAITING_ITEMS: usize = 256;

/// How long after a list this node took first it offers the list again,
/// exactly as it came, while every item of it is still held
/// ([`Shell::take_again`]): past gossipsub's duplicate cache time (p2p's
/// 120 s), and a slot's block after it, whose arrival makes gossipsub let
/// the list's id go. Where the host forwarded the list, it refuses the same
/// bytes for an hour, and nothing goes out. Where the verdict came too late
/// for gossipsub to forward it (every first hop busy past its 1 s), the
/// list goes out then instead of stopping here. Only a node of one host,
/// a rack or a sentry, sends it: never a home (node-net's bridge). It is
/// protocol time, and gossipsub's cache is wall time: on a devnet that
/// runs faster than real time the list comes back too soon, the host
/// refuses it as a duplicate, and nothing goes out.
pub const AGAIN_MS: u64 = 180_000;

/// The lists waiting to be offered again: past it by an eighth, those with
/// an item no longer held go first, then the oldest, down to it. Honest
/// traffic stays far below it (4,096 in 3 minutes is 22 lists a second,
/// sustained).
pub const AGAIN_LISTS: usize = 4_096;

/// How often the node's own transactions still held are offered again,
/// each alone, until a block holds them ([`Shell::take_own_again`]): 8
/// slots of 30 s, as the joiner's own items. The p2p host sends the same
/// bytes at most once an hour, so a lone transaction goes out again only
/// if its last send reached no peer; one first sent beside others goes out
/// alone once more, which peers that hold it answer Ignore.
pub const OWN_AGAIN_MS: u64 = 240_000;

/// A block of a head move, as the shell reads it: its root and slot, and
/// its AUTH, FAULTS and TXS items as the sections carry them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BlockItems {
    pub root: B32,
    pub slot: u64,
    pub auth: Vec<Vec<u8>>,
    pub faults: Vec<Vec<u8>>,
    pub txs: Vec<Vec<u8>>,
}

/// What a received list gets back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListVerdict {
    /// Transactions only, every one brought by it and held after it
    /// ([`Shell::list_from`]): forwarded whole by gossipsub, and none of it
    /// in the shell's own lists (the p2p host's contract for chain
    /// verdicts, `HostHandle::chain_verdict`). The host may still not
    /// forward it: past the verdict time, a copy judged again, or past its
    /// forwarding budget. Then what it brought stops at this node.
    Accept,
    /// Taken item by item, and not Accept: what it brought goes out in the
    /// shell's own lists, never in this list.
    Ignore,
    /// Refused whole (6.5): it costs its sender.
    Reject(ListRefused),
}

/// What the shell counts, for the snapshot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub lists: u64,
    /// Lists Accept, which the network forwards whole.
    pub lists_accepted: u64,
    pub lists_refused: u64,
    pub items_refused: u64,
    /// Verdicts the head couldn't give.
    pub unjudged: u64,
    /// Moves a machine reported it couldn't take.
    pub illegal: u64,
    /// Own transactions refused and dropped, own.log's write failing.
    pub own_log_failed: u64,
    /// Own transactions own.log showed held at open and the mempool took
    /// again.
    pub resent: u64,
    /// Peers' AUTH items left unjudged, past their bucket or the slot's
    /// [`SLOT_POPS`].
    pub over_budget: u64,
    /// Peers' AUTH items put off to a later pass, past [`PASS_POPS`].
    pub put_off: u64,
    /// Picked items the proposer's own block refused: each a place where
    /// the judge and the block differ.
    pub block_refused: u64,
}

/// The shell.
#[derive(Debug)]
pub struct Shell {
    txs: Mempool,
    pools: Pools,
    own: OwnLog,
    /// Held SignedTxs by txId.
    raw: BTreeMap<B32, Vec<u8>>,
    /// Held pool items, wrapped, by id.
    items: BTreeMap<B32, Vec<u8>>,
    events: Vec<OwnEvent>,
    /// What either machine held anew since the last take, oldest first:
    /// whether it is a transaction, and its id. The bytes are read at the
    /// take, so an item dropped since doesn't go out.
    out: Vec<(bool, B32)>,
    /// The node's own items held that no received list has carried yet:
    /// the first list that does brought them, as on a node that sees them
    /// first ([`Shell::list_from`]).
    own_unseen: BTreeSet<B32>,
    /// The lists this node took first, to offer again ([`AGAIN_MS`]): when,
    /// and each item's kind and id in the list's order, oldest first.
    again: VecDeque<(u64, Vec<(bool, B32)>)>,
    /// The node's own transactions held, each with when it last went out
    /// ([`OWN_AGAIN_MS`]).
    own_sent: BTreeMap<B32, u64>,
    counts: Counts,
    /// An own transaction own.log couldn't take, dropped: `add_own`
    /// refuses it in [`UNSAVED_WORDS`].
    unsaved: Option<B32>,
    /// Own transactions own.log showed held at open, not yet taken again
    /// or refused for good ([`Shell::resend`]).
    unsent: BTreeSet<B32>,
    /// Each peer's bucket: its level, in milliseconds of refill, and when
    /// it was last refilled.
    buckets: BTreeMap<B32, (u64, u64)>,
    /// PoP checks spent in the slot starting at the first value: in all,
    /// and by inbound peers.
    slot_pops: (u64, u32, u32),
    /// The pass at the first value, its `now_ms`: PoP checks spent, and
    /// first looks.
    pass_pops: (u64, u32, u32),
    /// AUTH items put off to a later pass: their peer, whether this node
    /// chose it, and section bytes.
    waiting: VecDeque<(B32, bool, Vec<u8>)>,
    /// The current call's `now_ms`.
    now_ms: u64,
    /// Whether the current list's peer is one this node chose.
    chosen: bool,
}

impl Shell {
    /// A shell over own.log at `own_log`, with the mempool's settings and
    /// the rule values and base fees to start from.
    pub fn open(own_log: &Path, cfg: Cfg, rules: MRules, b1: u128, b2: u128) -> Result<(Shell, Opened), OwnLogError> {
        let (own, opened) = OwnLog::open(own_log)?;
        let unsent = own.held().iter().map(|t| t.tx_id).collect();
        let shell = Shell {
            txs: Mempool::new(cfg, rules, b1, b2),
            pools: Pools::new(pools::Limits::default()),
            own,
            raw: BTreeMap::new(),
            items: BTreeMap::new(),
            events: Vec::new(),
            out: Vec::new(),
            own_unseen: BTreeSet::new(),
            again: VecDeque::new(),
            own_sent: BTreeMap::new(),
            counts: Counts::default(),
            unsaved: None,
            unsent,
            buckets: BTreeMap::new(),
            slot_pops: (0, 0, 0),
            pass_pops: (0, 0, 0),
            waiting: VecDeque::new(),
            now_ms: 0,
            chosen: false,
        };
        Ok((shell, opened))
    }

    /// After a restart: each own transaction own.log showed held at open,
    /// offered again as own, oldest first. One the mempool takes is done.
    /// One that fails its checks is dropped, and own.log says why. One the
    /// head can't judge now, or the mempool can't take now (0x0382), stays
    /// held and waits for the next call: `head` and `tick` make one while
    /// any wait. One a head found in a block leaves the wait.
    pub fn resend(&mut self, at: &impl AtNext, now_ms: u64) {
        let waiting: Vec<(B32, Vec<u8>)> = self
            .own
            .held()
            .iter()
            .filter(|t| self.unsent.contains(&t.tx_id))
            .map(|t| (t.tx_id, t.bytes.clone()))
            .collect();
        for (id, bytes) in waiting {
            match self.take_tx(at, &bytes, Source::Own, now_ms) {
                Ok(_) => {
                    self.unsent.remove(&id);
                    self.counts.resent += 1;
                }
                Err(r) if r.code == PENDING_CAP => {}
                Err(r) => {
                    self.unsent.remove(&id);
                    self.own_state(&id, OwnState::Dropped { why: Dropped::Inadmissible(r), at_ms: now_ms });
                }
            }
        }
        let own = &self.own;
        self.unsent.retain(|id| own.get(id).is_some_and(|t| t.state == OwnState::Held));
    }

    /// The id the shell holds `item` by, from a section's bytes: a pool
    /// item's wrapped hash, or the txId of a held transaction with these
    /// bytes. `None` for one it doesn't hold.
    pub fn held_id(&self, section: u16, item: &[u8]) -> Option<B32> {
        let id = match section {
            SECTION_AUTH => keccak256(&items::wrap(Kind::Auth, item)),
            // The wrapper names only the section, so any kind's bytes match.
            SECTION_FAULTS => keccak256(&items::wrap(Kind::Fault(0), item)),
            SECTION_TXS => return self.raw.iter().find(|(_, b)| b.as_slice() == item).map(|(i, _)| *i),
            _ => return None,
        };
        self.pools.get(&id).map(|_| id)
    }

    /// Counts a picked item the proposer's own block refused.
    pub fn count_block_refusal(&mut self) {
        self.counts.block_refused += 1;
    }

    /// Every own transaction own.log holds, oldest sent first, then by
    /// txId.
    pub fn own_all(&self) -> Vec<OwnTx> {
        let mut all: Vec<OwnTx> = self.own.all().cloned().collect();
        all.sort_by_key(|t| (t.sent_ms, t.tx_id));
        all
    }

    /// Own transactions own.log showed held at open, still waiting to be
    /// offered again.
    pub fn unsent(&self) -> usize {
        self.unsent.len()
    }

    /// A list from a peer: `peer` is the shell's key for it, `chosen` whether
    /// this node chose it (6.5's hold). The network forwards it on Accept.
    pub fn list(&mut self, at: &impl AtNext, peer: B32, chosen: bool, bytes: &[u8], now_ms: u64) -> ListVerdict {
        self.list_from(at, peer, chosen, bytes, now_ms, true)
    }

    /// [`Shell::list`], with `forwardable` false for a list the network
    /// can't forward whatever its verdict: one that came past its verdict
    /// time, with no ticket. It is Ignore, and what it brought goes to the
    /// own lists. They carry it on when packed into other bytes; packed
    /// again alone, an item is the list's own bytes, which gossipsub
    /// refuses as a duplicate for its cache time (120 s).
    ///
    /// Accept needs every item in the list held after the whole list (a
    /// later item can drop an earlier one: a version that beats it, a later
    /// authVersion, an eviction) and brought by it. An item is brought when
    /// this list's copy is the first this node took, either taken anew here
    /// or one of the node's own items that no received list carried before,
    /// as on a node that sees it first, so the verdict doesn't show whose it
    /// is. A copy of an item held already, or of one earlier in the list, is
    /// not brought: a list that only wraps again what nodes hold is Ignore,
    /// as p2p's contract allows, so no peer can make every node forward
    /// such lists.
    pub fn list_from(
        &mut self,
        at: &impl AtNext,
        peer: B32,
        chosen: bool,
        bytes: &[u8],
        now_ms: u64,
        forwardable: bool,
    ) -> ListVerdict {
        self.counts.lists += 1;
        let list = match items::read(bytes) {
            Ok(l) => l,
            Err(r) => {
                self.counts.lists_refused += 1;
                return ListVerdict::Reject(r);
            }
        };
        let from = if chosen { Source::Chosen } else { Source::Inbound };
        self.now_ms = now_ms;
        self.take_waiting(at);
        self.chosen = chosen;
        // What the list's items add to the own lists from here: dropped
        // again if the list goes on whole.
        let mark = self.out.len();
        let list_len = list.len();
        let mut brought = list_len > 0;
        // Each item taken: whether it is a transaction, and its id.
        let mut taken_ids: Vec<(bool, B32)> = Vec::with_capacity(list.len());
        for (i, it) in list.into_iter().enumerate() {
            let before = self.out.len();
            let taken = match it.kind {
                Kind::Tx => self.take_tx(at, it.block_item, from, now_ms).map(|id| (true, id)),
                kind => {
                    let wrapped = items::wrap(kind, it.block_item);
                    self.take_item(at, kind, it.block_item, wrapped, Origin::Peer(peer)).map(|id| (false, id))
                }
            };
            // Held anew, an item goes to the own lists, and only then: a
            // copy, or a FAULTS item whose fault the pools hold under
            // another item (taken unjudged, not held), adds nothing. An own
            // item is brought by the first list that carries it.
            let anew = self.out.len() > before;
            let own_first = matches!(taken, Ok((_, id)) if self.own_unseen.remove(&id));
            brought &= anew || own_first;
            match taken {
                Ok(id) => taken_ids.push(id),
                Err(r) => {
                    brought = false;
                    self.counts.items_refused += 1;
                    // A signature or PoP that doesn't verify: the list is
                    // refused whole, so its sender pays, and the rest of it
                    // isn't judged. Items before it stay taken.
                    if it.kind == Kind::Auth && fails_signature(&r) {
                        self.counts.lists_refused += 1;
                        return ListVerdict::Reject(ListRefused::Signature(i));
                    }
                }
            }
        }
        let held = taken_ids
            .iter()
            .all(|(tx, id)| if *tx { self.txs.get(id).is_some() } else { self.pools.get(id).is_some() });
        // rc.20 forwards transaction lists only. A list with an AUTH or
        // FAULTS item stays Ignore, its items in the own lists, as in rc.19:
        // an AUTH item every pool held could ride in a block beside a TDH
        // apply that halts the nodes executing it, and no join or key change
        // goes through before rule version 2's switch anyway (rc.21 opens
        // them).
        let txs_only = taken_ids.len() == list_len && taken_ids.iter().all(|(tx, _)| *tx);
        brought &= txs_only;
        if brought && held {
            // The network may not carry it on (a verdict too late, no
            // ticket): offered again, as it came, once gossipsub lets its
            // id go.
            self.again.push_back((now_ms.saturating_add(AGAIN_MS), taken_ids));
            // Past the bound by an eighth: those with an item gone go
            // first, in one sweep rather than one on every list, then the
            // oldest, down to the bound.
            if self.again.len() > AGAIN_LISTS + AGAIN_LISTS / 8 {
                let (raw, items) = (&self.raw, &self.items);
                self.again.retain(|(_, ids)| {
                    ids.iter().all(|(tx, id)| if *tx { raw.contains_key(id) } else { items.contains_key(id) })
                });
                while self.again.len() > AGAIN_LISTS {
                    self.again.pop_front();
                }
            }
        }
        if !(brought && held && forwardable) {
            return ListVerdict::Ignore;
        }
        // The list goes on whole: its items, packed again, would go out a
        // second time, or as the same bytes gossipsub refuses.
        self.out.truncate(mark);
        self.counts.lists_accepted += 1;
        ListVerdict::Accept
    }

    /// An own item: a SignedTx, an AuthPoolItem or a FaultPoolItem, whole.
    pub fn add_own(&mut self, at: &impl AtNext, now_ms: u64, item: &[u8]) -> Result<Added, Refused> {
        let one = items::write(&[item]);
        let read = items::read(&one).map_err(|r| Refused::new(items::list_reject(r)))?;
        let [it] = read.as_slice() else { return Err(Refused::new(items::list_reject(ListRefused::Frame))) };
        match it.kind {
            Kind::Tx => {
                self.unsaved = None;
                let taken = self.take_tx(at, it.block_item, Source::Own, now_ms);
                if self.unsaved.take().is_some() {
                    return Err(Refused { reject: Reject::new(PENDING_CAP), words: UNSAVED_WORDS });
                }
                let tx_id = taken.map_err(Refused::new)?;
                let eligible_ms = self.txs.eligible_at(&tx_id).unwrap_or(now_ms);
                Ok(Added { tx_id, eligible_ms })
            }
            kind => {
                let id = self.take_item(at, kind, it.block_item, item.to_vec(), Origin::Own).map_err(Refused::new)?;
                Ok(Added { tx_id: id, eligible_ms: now_ms })
            }
        }
    }

    /// A SignedTx a client handed this node's API mode to relay (the
    /// public gateway's submit): judged as a chosen peer's copy is, held
    /// and forwarded, never written to own.log or counted as this node's
    /// own. Only a SignedTx: any other pool item is refused (0x0105).
    pub fn add_relayed(&mut self, at: &impl AtNext, now_ms: u64, item: &[u8]) -> Result<Added, Refused> {
        let one = items::write(&[item]);
        let read = items::read(&one).map_err(|r| Refused::new(items::list_reject(r)))?;
        let [it] = read.as_slice() else { return Err(Refused::new(items::list_reject(ListRefused::Frame))) };
        if it.kind != Kind::Tx {
            return Err(Refused::new(Reject::new(chain_tx::codes::UNKNOWN_SCHEMA)));
        }
        let tx_id = self.take_tx(at, it.block_item, Source::Chosen, now_ms).map_err(Refused::new)?;
        let eligible_ms = self.txs.eligible_at(&tx_id).unwrap_or(now_ms);
        Ok(Added { tx_id, eligible_ms })
    }

    /// Whether the mempool holds transaction `tx_id` now.
    pub fn holds_tx(&self, tx_id: &B32) -> bool {
        self.txs.get(tx_id).is_some()
    }

    /// One FAULTS item this node built (kind 1 or 2), as its own.
    pub fn add_own_fault(&mut self, at: &impl AtNext, block_item: &[u8]) -> Result<B32, Reject> {
        let kind = Kind::Fault(u16::from_be_bytes([block_item[0], *block_item.get(1).unwrap_or(&0)]));
        let wrapped = items::wrap(kind, block_item);
        self.take_item(at, kind, block_item, wrapped, Origin::Own)
    }

    /// The head moved: `joined` and `left` are the blocks that joined the
    /// head's chain and left it, oldest first (the module doc's order).
    pub fn head(&mut self, at: &impl AtNext, joined: &[BlockItems], left: &[BlockItems], now_ms: u64) {
        // 1. What the new blocks include.
        let mut included = Vec::new();
        for b in joined {
            // A pool item's id is its wrapped bytes' hash; the wrapper names
            // only the section, so any FAULTS kind gives the same bytes.
            for (kind, list) in [(Kind::Auth, &b.auth), (Kind::Fault(0), &b.faults)] {
                included.extend(list.iter().map(|it| keccak256(&items::wrap(kind, it))));
            }
            for tx in &b.txs {
                if let Some(Ok(t)) = at.envelope(tx) {
                    if self.own.get(&t.tx_id).is_some() {
                        self.own_state(&t.tx_id, OwnState::Included { root: b.root, slot: b.slot });
                    }
                }
            }
        }
        // 2. Transactions at the new head.
        let (b1, b2) = at.base_fees();
        let spaces: Vec<Namespace> = self.txs.namespaces().copied().collect();
        let mut nexts = Vec::with_capacity(spaces.len());
        for ns in &spaces {
            match at.next_nonce(ns) {
                Some(n) => nexts.push((*ns, n)),
                None => self.counts.unjudged += 1,
            }
        }
        let next_of: BTreeMap<Namespace, u64> = nexts.iter().copied().collect();
        let inadmissible = self.judge_held(at, &next_of, None);
        let rules = MRules::from(at.rules());
        let fx = self.txs.apply(MEvent::Head(Head { nexts, b1, b2, slot_ms: at.slot_ms(), rules, inadmissible }));
        self.tx_effects(at, fx, Source::Inbound, now_ms);
        // 3. Pool items at the new head.
        let mut verdicts = Vec::new();
        for (id, wrapped) in &self.items {
            let inner = &wrapped[4..];
            let v = if wrapped[..2] == items::SCHEMA_AUTH_POOL_ITEM.to_be_bytes() {
                at.auth(inner)
            } else {
                at.fault(inner)
            };
            match v {
                Some(v) => verdicts.push((*id, v)),
                // Not judged: kept as it is.
                None => {
                    self.counts.unjudged += 1;
                    verdicts.push((*id, Ok(())));
                }
            }
        }
        let fx = self.pools.apply(pools::Event::Head { included, verdicts });
        self.pool_effects(fx);
        // Each held AUTH item's answers pinned again: those a fresh flush
        // took while it was first judged are back, as it was judged here.
        for (id, wrapped) in &self.items {
            if wrapped[..2] == items::SCHEMA_AUTH_POOL_ITEM.to_be_bytes() {
                at.held(Kind::Auth, id, &wrapped[4..]);
            }
        }
        // 4. What the head move took off the chain comes back.
        for b in left {
            for it in &b.auth {
                let _ = self.take_item(at, Kind::Auth, it, items::wrap(Kind::Auth, it), Origin::Block);
            }
            for it in &b.faults {
                let k = Kind::Fault(u16::from_be_bytes([it[0], *it.get(1).unwrap_or(&0)]));
                let _ = self.take_item(at, k, it, items::wrap(k, it), Origin::Block);
            }
            for tx in &b.txs {
                let own = at.envelope(tx).and_then(|r| r.ok()).filter(|t| self.own.get(&t.tx_id).is_some());
                match own {
                    Some(t) => {
                        self.own_state(&t.tx_id, OwnState::Held);
                        self.events.push(OwnEvent::Back { tx_id: t.tx_id, at_ms: now_ms });
                        let _ = self.take_tx(at, tx, Source::Own, now_ms);
                    }
                    None => {
                        let _ = self.take_tx(at, tx, Source::Chosen, now_ms);
                    }
                }
            }
        }
        if !self.unsent.is_empty() {
            self.resend(at, now_ms);
        }
    }

    /// The clock moved: `slot_ms` is the next slot's start.
    pub fn tick(&mut self, at: &impl AtNext, slot_ms: u64, now_ms: u64) {
        self.now_ms = now_ms;
        if !self.unsent.is_empty() {
            self.resend(at, now_ms);
        }
        self.take_waiting(at);
        let fx = self.txs.apply(MEvent::Tick { slot_ms });
        self.tx_effects(at, fx, Source::Inbound, now_ms);
    }

    /// The proposer's pick for a block at the next slot, within `room`
    /// and the section caps of the rule set there. Each item passes after
    /// the ones before it; a pool item that fails there is passed over and
    /// the pick asks again, at most four times.
    ///
    /// The block's renewal reads (VOTES' and AUTH's, `lapse::Renewals`)
    /// take none of `room`: they are block state work outside every RU
    /// budget (CHAIN-SPEC 8.3, 8.1's renewal rule), at most LapseSweep and
    /// each LapseBits chunk once a block, 11 records and 40,700 RU at
    /// launch (vector renewalBlock), which `Renewals::for_block` enforces;
    /// the marks they write sit in 3.2's system commit bound
    /// (`Rules::system_commit_records`' `renewal_marks`).
    pub fn pick(&mut self, at: &impl AtNext, now_ms: u64, room: &Room) -> Picked {
        self.pick_without(at, now_ms, room, &BTreeSet::new())
    }

    /// [`Shell::pick`], passing over the held items and transactions in
    /// `held_back`: those the proposer's own block refused on this head at
    /// this slot (`Pool::refused`). A transaction held back takes its
    /// namespace's later nonces with it, which can't go before it.
    pub fn pick_without(&mut self, at: &impl AtNext, now_ms: u64, room: &Room, held_back: &BTreeSet<B32>) -> Picked {
        let rules = at.rules();
        let cap = |c: Cap, id: u16| {
            let s = rules.section_cap(id);
            pools::Cap { items: c.items.min(u32::from(s.max_items)), bytes: c.bytes.min(u64::from(s.max_bytes)) }
        };
        let mut proom = pools::Room {
            auth: cap(room.auth, SECTION_AUTH),
            faults: cap(room.faults, SECTION_FAULTS),
            bytes: room.consensus_bytes,
            skip: held_back.clone(),
        };
        let mut txs = self.tx_pick(now_ms, at.slot_ms(), room.txs);
        if !held_back.is_empty() {
            let back: Vec<(Namespace, u64)> =
                held_back.iter().filter_map(|i| self.txs.get(i)).map(|h| (h.tx.ns, h.tx.nonce)).collect();
            let after_back = |i: &B32| {
                self.txs.get(i).is_some_and(|h| back.iter().any(|(ns, n)| h.tx.ns == *ns && h.tx.nonce >= *n))
            };
            txs.retain(|i| !after_back(i));
        }
        let tb: Vec<&[u8]> = txs.iter().filter_map(|i| self.raw.get(i)).map(|v| v.as_slice()).collect();
        let mut picked = Picked::default();
        for _ in 0..4 {
            let (a, f) = self.pools.pick(&proom);
            let inner =
                |ids: &[B32]| -> Vec<&[u8]> { ids.iter().filter_map(|i| self.items.get(i)).map(|w| &w[4..]).collect() };
            let (ab, fb) = (inner(&a), inner(&f));
            let Some([ok_a, ok_f, ok_t]) = at.in_order(&ab, &fb, &tb) else {
                self.counts.unjudged += 1;
                return Picked::default();
            };
            let keep = |bytes: &[&[u8]], ok: &[bool]| -> Vec<Vec<u8>> {
                bytes.iter().zip(ok).filter(|(_, k)| **k).map(|(b, _)| b.to_vec()).collect()
            };
            picked = Picked { auth: keep(&ab, &ok_a), faults: keep(&fb, &ok_f), txs: keep(&tb, &ok_t) };
            let failed: Vec<B32> =
                a.iter().zip(&ok_a).chain(f.iter().zip(&ok_f)).filter(|(_, ok)| !**ok).map(|(i, _)| *i).collect();
            if failed.is_empty() {
                break;
            }
            // Ask again past the failures: another item may take the room.
            proom.skip.extend(failed);
        }
        picked
    }

    /// The mempool's selection, its bytes counted with their 4-byte
    /// prefixes as `room` counts them.
    fn tx_pick(&self, now_ms: u64, slot_ms: u64, room: Budget) -> Vec<B32> {
        let mut out = self.txs.select(now_ms, slot_ms, room);
        let with_prefixes = |ids: &[B32]| -> u64 {
            ids.iter().filter_map(|i| self.txs.get(i)).map(|h| u64::from(h.tx.bytes) + 4).sum()
        };
        while !out.is_empty() && with_prefixes(&out) > room.bytes {
            out.pop();
        }
        // P61 "Private groups" (6.5): a group's epoch key's commit before a
        // joiner's commit for the group.
        key_epoch::joiners_after_commits(&out, |id| self.txs.get(id).map(|h| h.tx.ns), |id| self.joiner_group(id))
    }

    /// The group of a joiner's KEY_EPOCH_COMMIT (P61 "Private groups"): one a
    /// wallet signs, not an epoch key; `None` for any other transaction.
    fn joiner_group(&self, id: &B32) -> Option<B32> {
        let tx = chain_tx::envelope::SignedTx::decode(self.raw.get(id)?).ok()?;
        if tx.op_type != chain_tx::ops::code::KEY_EPOCH_COMMIT || tx.header.is_epoch_key() {
            return None;
        }
        match chain_tx::ops::Op::from_value(tx.op_type, &tx.body)? {
            chain_tx::ops::Op::KeyEpochCommit(o) => Some(o.g),
            _ => None,
        }
    }

    /// The lists to publish: every transaction and pool item held anew
    /// since the last call and held still, but those an Accept list
    /// brought, which it carries on itself, packed within the topic's caps.
    pub fn take_lists(&mut self) -> Vec<Vec<u8>> {
        self.take_list_items().iter().map(|g| items::write_group(g)).collect()
    }

    /// The lists this node took first that are due at `now_ms` to be
    /// offered again ([`AGAIN_MS`]), each with its items as it came, for
    /// the network's `resend_pool`, one call a list. One with an item no
    /// longer held (in a block, dropped, beaten) is let go.
    pub fn take_again(&mut self, now_ms: u64) -> Vec<Vec<Vec<u8>>> {
        let mut due = Vec::new();
        while self.again.front().is_some_and(|(at, _)| *at <= now_ms) {
            let Some((_, ids)) = self.again.pop_front() else { break };
            let items: Option<Vec<Vec<u8>>> =
                ids.iter().map(|(tx, id)| if *tx { self.raw.get(id) } else { self.items.get(id) }.cloned()).collect();
            due.extend(items);
        }
        due
    }

    /// The node's own transactions still held that are due at `now_ms` to
    /// go out again ([`OWN_AGAIN_MS`]), each alone, for the network's
    /// `publish_pool`, one call a list: a send that reached no peer (none
    /// up, or a home's session host with none) left the transaction
    /// nowhere but here.
    pub fn take_own_again(&mut self, now_ms: u64) -> Vec<Vec<Vec<u8>>> {
        let raw = &self.raw;
        self.own_sent.retain(|id, _| raw.contains_key(id));
        let mut due = Vec::new();
        for (id, at) in self.own_sent.iter_mut() {
            if now_ms >= at.saturating_add(OWN_AGAIN_MS) {
                if let Some(bytes) = raw.get(id) {
                    due.push(vec![bytes.clone()]);
                    *at = now_ms;
                }
            }
        }
        due
    }

    /// [`Shell::take_lists`]' lists, each as its items, for the network's
    /// `publish_pool`, one call a list.
    pub fn take_list_items(&mut self) -> Vec<Vec<Vec<u8>>> {
        let mut once = BTreeSet::new();
        let held: Vec<Vec<u8>> = std::mem::take(&mut self.out)
            .into_iter()
            .filter(|k| once.insert(*k))
            .filter_map(|(tx, id)| if tx { self.raw.get(&id) } else { self.items.get(&id) }.cloned())
            .collect();
        items::pack_groups(&held)
    }

    /// The events of own transactions since the last call, oldest first.
    pub fn own_events(&mut self) -> Vec<OwnEvent> {
        std::mem::take(&mut self.events)
    }

    /// One own transaction, as own.log keeps it.
    pub fn own(&self, tx_id: &B32) -> Option<OwnTx> {
        self.own.get(tx_id).cloned()
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }

    pub fn mempool(&self) -> &Mempool {
        &self.txs
    }

    pub fn pools(&self) -> &Pools {
        &self.pools
    }

    /// Takes a SignedTx copy: its txId when held (or held already), else
    /// the refusal.
    fn take_tx(&mut self, at: &impl AtNext, bytes: &[u8], from: Source, now_ms: u64) -> Result<B32, Reject> {
        let not_now = Reject::new(PENDING_CAP);
        let tx = match at.envelope(bytes) {
            Some(Ok(t)) => t,
            Some(Err(r)) => return Err(r),
            None => {
                self.counts.unjudged += 1;
                return Err(not_now);
            }
        };
        let Some(next) = self.txs.next(&tx.ns).or_else(|| at.next_nonce(&tx.ns)) else {
            self.counts.unjudged += 1;
            return Err(not_now);
        };
        if self.txs.get(&tx.tx_id).is_some() {
            let fx = self.txs.apply(MEvent::Tx { tx, next, verdict: Ok(()), from, now_ms });
            self.tx_effects(at, fx, from, now_ms);
            return Ok(tx.tx_id);
        }
        // Apply the mempool's window before collecting or judging predecessors.
        window_check(tx.nonce, next, u64::from(self.txs.rules().nonce_window))?;
        let lower = self.lower(&tx.ns, next, tx.nonce);
        let lower_bytes: Vec<&[u8]> = lower.iter().filter_map(|i| self.raw.get(i)).map(|v| v.as_slice()).collect();
        let Some(verdict) = at.admit(&lower_bytes, bytes) else {
            self.counts.unjudged += 1;
            return Err(not_now);
        };
        self.raw.insert(tx.tx_id, bytes.to_vec());
        let fx = self.txs.apply(MEvent::Tx { tx, next, verdict, from, now_ms });
        let refused = fx.iter().find_map(|e| match e {
            MEffect::Refuse { tx_id, reject } if *tx_id == tx.tx_id => Some(*reject),
            _ => None,
        });
        self.tx_effects(at, fx, from, now_ms);
        match refused {
            Some(r) => {
                self.raw.remove(&tx.tx_id);
                Err(r)
            }
            None if self.txs.get(&tx.tx_id).is_some() => Ok(tx.tx_id),
            None => {
                // An illegal move: nothing held.
                self.raw.remove(&tx.tx_id);
                Err(not_now)
            }
        }
    }

    /// The highest-ranked held version of each nonce from `from` below
    /// `below` in `ns`, in nonce order: what a nonce is judged after. A
    /// private group's commit (P61 "Private groups", 6.5) is judged after
    /// every proposal of the group the mempool holds, in index order, since
    /// they share the group's day cap, and after no held commit: 6.5 holds
    /// a commit only for the group's current epoch n, so a commit for n + 1
    /// is judged against the head's key of epoch n and refused (step 8,
    /// 0x0206), never held above commit n. The mempool's judging alone: a
    /// block runs its items in order.
    fn lower(&self, ns: &Namespace, from: u64, below: u64) -> Vec<B32> {
        if key_epoch::is_commits(ns) {
            let proposals = key_epoch::proposals(&ns.principal);
            let Some(next) = self.txs.next(&proposals) else { return Vec::new() };
            let held = |n: u64| self.txs.versions(&proposals, n)?.held.first().map(|v| v.tx_id);
            return (next..).map_while(held).collect();
        }
        self.txs.top_ids(ns, from, below)
    }

    /// Every held transaction, or those of `only`'s namespace above its
    /// nonce, judged in nonce order after the lower ones: those that fail,
    /// with their codes. A namespace whose next is unknown is left out.
    fn judge_held(
        &mut self,
        at: &impl AtNext,
        nexts: &BTreeMap<Namespace, u64>,
        only: Option<(Namespace, u64)>,
    ) -> Vec<(B32, Reject)> {
        let mut by_ns: BTreeMap<Namespace, BTreeMap<u64, Vec<B32>>> = BTreeMap::new();
        for h in self.txs.held() {
            if only.is_some_and(|(ns, above)| h.tx.ns != ns || h.tx.nonce <= above) {
                continue;
            }
            by_ns.entry(h.tx.ns).or_default().entry(h.tx.nonce).or_default().push(h.tx.tx_id);
        }
        let mut bad = Vec::new();
        for (ns, nonces) in by_ns {
            let Some(&next) = nexts.get(&ns).or(self.txs.next(&ns).as_ref()) else { continue };
            for (n, ids) in nonces {
                let lower = self.lower(&ns, next, n);
                let lower_bytes: Vec<&[u8]> =
                    lower.iter().filter_map(|i| self.raw.get(i)).map(|v| v.as_slice()).collect();
                for id in ids {
                    let Some(bytes) = self.raw.get(&id) else { continue };
                    match at.admit(&lower_bytes, bytes) {
                        Some(Err(r)) => bad.push((id, r)),
                        Some(Ok(())) => {}
                        None => self.counts.unjudged += 1,
                    }
                }
            }
        }
        bad
    }

    /// Carries out the mempool's effects. `from` is the source of the
    /// event that made them: a forward of an own transaction writes
    /// own.log first.
    fn tx_effects(&mut self, at: &impl AtNext, fx: Vec<MEffect>, from: Source, now_ms: u64) {
        let mut queue = std::collections::VecDeque::from(fx);
        while let Some(e) = queue.pop_front() {
            match e {
                MEffect::Forward(id) => {
                    if !self.raw.contains_key(&id) {
                        continue;
                    }
                    if from == Source::Own {
                        let Some(bytes) = self.raw.get(&id).cloned() else { continue };
                        match self.own.sent(id, &bytes, now_ms) {
                            // Its first send: no received list has carried
                            // it yet. One sent before (a restart's resend,
                            // or back from a block that left the chain) is
                            // as anyone's there.
                            Ok(true) => {
                                self.events.push(OwnEvent::Held { tx_id: id, at_ms: now_ms });
                                self.own_unseen.insert(id);
                            }
                            Ok(false) => {}
                            // Not on disk: it doesn't go out, so a restart
                            // never loses a transaction the network has,
                            // and the mempool drops it, so no pick of this
                            // node's puts it in a block either. The holder
                            // is told (`add_own`).
                            Err(_) => {
                                self.counts.own_log_failed += 1;
                                self.unsaved = Some(id);
                                let r = Reject::new(PENDING_CAP);
                                queue.extend(self.txs.apply(MEvent::Inadmissible(vec![(id, r)])));
                                continue;
                            }
                        }
                        self.own_sent.insert(id, now_ms);
                    }
                    self.out.push((true, id));
                }
                MEffect::Drop { tx_id, why } => {
                    self.raw.remove(&tx_id);
                    self.own_sent.remove(&tx_id);
                    self.own_unseen.remove(&tx_id);
                    let included = matches!(self.own.get(&tx_id).map(|t| t.state), Some(OwnState::Included { .. }));
                    if self.own.get(&tx_id).is_some() && !included {
                        self.own_state(&tx_id, OwnState::Dropped { why, at_ms: now_ms });
                    }
                }
                MEffect::Rejudge { ns, above } => {
                    let bad = self.judge_held(at, &BTreeMap::new(), Some((ns, above)));
                    queue.extend(self.txs.apply(MEvent::Inadmissible(bad)));
                }
                MEffect::Refuse { .. } | MEffect::Block(_) => {}
                MEffect::Illegal(_) => self.counts.illegal += 1,
            }
        }
    }

    /// Takes a pool item copy: its id when held (or held already), else
    /// the refusal.
    fn take_item(
        &mut self,
        at: &impl AtNext,
        kind: Kind,
        block_item: &[u8],
        wrapped: Vec<u8>,
        from: Origin,
    ) -> Result<B32, Reject> {
        let id = keccak256(&wrapped);
        if self.pools.get(&id).is_some() {
            return Ok(id);
        }
        let (key, section) = match kind {
            Kind::Auth => (items::auth_key(block_item, at.rules())?, SECTION_AUTH),
            Kind::Fault(_) => (items::fault_key(block_item)?, SECTION_FAULTS),
            Kind::Tx => return Err(Reject::new(chain_tx::codes::FIELD_RULE)),
        };
        let bytes = u32::try_from(block_item.len()).map_err(|_| Reject::new(chain_tx::codes::FIELD_BOUND))?;
        // Past its section's byte cap at the next slot it fits no block:
        // held, it would never be picked.
        if bytes > at.rules().section_cap(section).max_bytes {
            return Err(Reject::new(chain_tx::codes::FIELD_BOUND));
        }
        let item = Item { id, key, bytes };
        // What the pools turn away whatever its verdict costs no check.
        if let Some(fx) = self.pools.screen(&item, from) {
            let refused = refusal(&fx, &id);
            self.pool_effects(fx);
            return refused.map_or(Ok(id), Err);
        }
        // A peer's AUTH item: its first look and its PoP checks within
        // its bucket, the slot's and the pass's budgets (the flood
        // analysis).
        let verdict = match (kind, from) {
            (Kind::Auth, Origin::Peer(p)) => self.judge_peer_auth(at, p, block_item)?,
            _ => {
                let v = match kind {
                    Kind::Auth => at.auth(block_item),
                    _ => at.fault(block_item),
                };
                let Some(v) = v else {
                    self.counts.unjudged += 1;
                    return Err(Reject::new(PENDING_CAP));
                };
                v
            }
        };
        let fx = self.pools.apply(pools::Event::Item { item, verdict, from });
        let refused = refusal(&fx, &id);
        if self.pools.get(&id).is_some() {
            at.held(kind, &id, block_item);
            self.items.insert(id, wrapped);
            if from == Origin::Own {
                self.own_unseen.insert(id);
            }
        }
        self.pool_effects(fx);
        match refused {
            Some(r) => Err(r),
            // A copy of a held fault: one item, not this one.
            None => Ok(id),
        }
    }

    fn pool_effects(&mut self, fx: Vec<pools::Effect>) {
        for e in fx {
            match e {
                pools::Effect::Forward(id) => {
                    if self.items.contains_key(&id) {
                        self.out.push((false, id));
                    }
                }
                pools::Effect::Drop { id, .. } => {
                    self.items.remove(&id);
                    self.own_unseen.remove(&id);
                }
                pools::Effect::Refuse { .. } => {}
                pools::Effect::Illegal(_) => self.counts.illegal += 1,
            }
        }
    }

    fn own_state(&mut self, tx_id: &B32, state: OwnState) {
        if self.own.state(tx_id, state).unwrap_or(false) {
            let ev = match state {
                OwnState::Held => None,
                OwnState::Dropped { why, at_ms } => Some(OwnEvent::Dropped { tx_id: *tx_id, why, at_ms }),
                OwnState::Included { root, slot } => Some(OwnEvent::Included { tx_id: *tx_id, root, slot }),
            };
            self.events.extend(ev);
        }
    }
}

/// The pools' refusal of item `id` among `fx`, if any.
fn refusal(fx: &[pools::Effect], id: &B32) -> Option<Reject> {
    fx.iter().find_map(|e| match e {
        pools::Effect::Refuse { id: i, reject } if i == id => Some(*reject),
        _ => None,
    })
}

/// An AUTH item's PoP checks under `rules`: one a key of a kind 1, 2, 5
/// or 6, and one for an item naming none, for its recovery; one for a
/// kind 3, its rejoin signature.
fn pop_cost(item: &[u8], rules: &Rules) -> u32 {
    let keys = match decode_auth_item_under(item, rules) {
        Ok(AuthItem::Authorization(a) | AuthItem::ByDelegate(a, _)) => a.keys.len(),
        Ok(AuthItem::Grant(g) | AuthItem::GrantByDelegate(g, _)) => g.keys.len(),
        Ok(AuthItem::Rejoin(_)) | Err(_) => 1,
    };
    keys.max(1) as u32
}

/// Whether an AUTH item's refusal is 8.1's check 9 (no weight) or check 10
/// (a key barred, named by another account, or dropped too lately).
fn fails_standing(r: &Reject) -> bool {
    [AUTH_NO_TDH, KEY_BARRED, KEY_NAMED, KEY_CHANGED].contains(&r.code)
}

impl Shell {
    /// Peer `p`'s AUTH item judged within its budgets: its verdict, or
    /// "not now" (0x0382) when it is left unjudged or put off.
    /// 1. The first look (`AtNext::auth_first`), within the pass's
    ///    [`PASS_LOOKS`] and with a check left in the bucket. What it
    ///    refuses costs one check, two for check 9 or 10, and nothing of
    ///    the slot's or the pass's PoP checks.
    /// 2. Its PoP checks, within its bucket, the slot's share for its kind
    ///    of peer and the pass's: past the bucket or the slot it is left
    ///    unjudged, past the pass it waits for the next.
    /// 3. The rest of its checks (`AtNext::auth`).
    fn judge_peer_auth(&mut self, at: &impl AtNext, p: B32, item: &[u8]) -> Result<Result<(), Reject>, Reject> {
        let not_now = Reject::new(PENDING_CAP);
        let now = self.now_ms;
        let slot = at.slot_ms();
        if self.slot_pops.0 != slot {
            self.slot_pops = (slot, 0, 0);
        }
        if self.pass_pops.0 != now {
            self.pass_pops = (now, 0, 0);
        }
        let level = self.refill(p);
        if level < PEER_REFILL_MS {
            self.counts.over_budget += 1;
            return Err(not_now);
        }
        if self.pass_pops.2 >= PASS_LOOKS {
            self.put_off(p, item);
            return Err(not_now);
        }
        self.pass_pops.2 += 1;
        let Some(first) = at.auth_first(item) else {
            self.counts.unjudged += 1;
            return Err(not_now);
        };
        if let Err(r) = first {
            // Check 9 or 10 failing here: its sender judged it at another
            // head, around a TDH apply or a block naming its key, or sent it
            // to flood. It costs the sender's bucket twice; no list is
            // refused for it, so an honest relay loses nothing but budget.
            self.debit(p, if fails_standing(&r) { 2 } else { 1 });
            return Ok(Err(r));
        }
        let cost = pop_cost(item, at.rules());
        let share = if self.chosen { SLOT_POPS } else { SLOT_POPS / 2 };
        let (_, all, inbound) = self.slot_pops;
        let mine = if self.chosen { all } else { inbound };
        if level < u64::from(cost) * PEER_REFILL_MS || all + cost > SLOT_POPS || mine + cost > share {
            self.debit(p, 1);
            self.counts.over_budget += 1;
            return Err(not_now);
        }
        if self.pass_pops.1 + cost > PASS_POPS {
            self.put_off(p, item);
            return Err(not_now);
        }
        self.debit(p, cost);
        self.slot_pops.1 += cost;
        if !self.chosen {
            self.slot_pops.2 += cost;
        }
        self.pass_pops.1 += cost;
        match at.auth(item) {
            Some(v) => Ok(v),
            None => {
                self.counts.unjudged += 1;
                Err(not_now)
            }
        }
    }

    /// Peer `p`'s bucket, refilled to now: its level in milliseconds of
    /// refill. A peer not seen before starts at [`PEER_START`].
    fn refill(&mut self, p: B32) -> u64 {
        let now = self.now_ms;
        let full = u64::from(PEER_BURST) * PEER_REFILL_MS;
        if self.buckets.len() > 4 * WAITING_ITEMS {
            // Peers long quiet hold full buckets: nothing to keep.
            self.buckets.retain(|_, b| b.0 + now.saturating_sub(b.1) < full);
        }
        let b = self.buckets.entry(p).or_insert((u64::from(PEER_START) * PEER_REFILL_MS, now));
        b.0 = (b.0 + now.saturating_sub(b.1)).min(full);
        b.1 = now;
        b.0
    }

    /// Takes `checks` from peer `p`'s bucket.
    fn debit(&mut self, p: B32, checks: u32) {
        if let Some(b) = self.buckets.get_mut(&p) {
            b.0 = b.0.saturating_sub(u64::from(checks) * PEER_REFILL_MS);
        }
    }

    /// Puts peer `p`'s AUTH item off to a later pass, if the queue has room
    /// for its kind of peer.
    fn put_off(&mut self, p: B32, item: &[u8]) {
        let inbound = self.waiting.iter().filter(|w| !w.1).count();
        if self.waiting.len() < WAITING_ITEMS && (self.chosen || inbound < WAITING_ITEMS / 2) {
            self.waiting.push_back((p, self.chosen, item.to_vec()));
            self.counts.put_off += 1;
        } else {
            self.counts.over_budget += 1;
        }
    }

    /// The AUTH items put off to a later pass, oldest first, each once:
    /// one this pass still has no room for goes back to the queue's end.
    fn take_waiting(&mut self, at: &impl AtNext) {
        let was = self.chosen;
        for _ in 0..self.waiting.len() {
            let Some((p, chosen, item)) = self.waiting.pop_front() else { break };
            self.chosen = chosen;
            let wrapped = items::wrap(Kind::Auth, &item);
            let _ = self.take_item(at, Kind::Auth, &item, wrapped, Origin::Peer(p));
        }
        self.chosen = was;
    }

    /// AUTH items waiting for a later pass.
    pub fn waiting(&self) -> usize {
        self.waiting.len()
    }

    /// The ids of the AUTH items the pools hold.
    pub fn held_auth_ids(&self) -> BTreeSet<B32> {
        self.pools.held().filter(|h| matches!(h.item.key, pools::Key::Auth { .. })).map(|h| h.item.id).collect()
    }
}

/// Whether an AUTH item's refusal is 8.1's check 4 (the wallet's
/// signature, field 9) or check 5 (a key's PoP): refusals no state makes.
fn fails_signature(r: &Reject) -> bool {
    *r == Reject::field(BAD_SIGNATURE, 9, 0) || *r == Reject::field(NONCANONICAL_SIGNATURE, 9, 0) || r.code == AUTH_POP
}
