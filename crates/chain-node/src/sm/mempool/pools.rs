//! The AUTH and FAULTS pools (CHAIN-SPEC 6.5's pool items) as a pure state
//! machine, beside the transactions' [`super::Mempool`]. It decides which
//! AuthPoolItems and FaultPoolItems this validator holds and forwards,
//! which it refuses or drops, and which it offers a block it proposes.
//!
//! The machine reads only what the shell gives of an item: its id (the
//! keccak256 of the pool item's bytes), its key and its length. It never
//! reads state. The shell judges for it, against the post-state of its
//! head as in a block at the next slot (6.5; 8.5's "a pool item is checked
//! against the post-state of the node's head as in a block at
//! `currentSlot`"):
//! - **With each item** it gives the verdict of 8.1's checks for an AUTH
//!   item, or 8.5's for a FAULTS item, as the block's first item of its
//!   section.
//! - **With each new head**, a reorg included, it gives the verdict of
//!   every held item, and the ids of the pool items the blocks that joined
//!   the head's chain include. An item of a block a head move took off the
//!   head's chain comes back as an [`Event::Item`] from
//!   [`Origin::Block`], with its verdict at the new head: it is held again
//!   if it still passes.
//!
//! The rules, from 6.5:
//! - **Kinds.** A FaultPoolItem carries kind 1 (votes) or 2 (proposals).
//!   Kinds 3 and 4 are refused with 0x2C20 FAULT_KIND: they travel only
//!   inside an evidence bundle.
//! - **Keeping.** An item is held while it passes its checks, and
//!   forwarded once, when it is first held. It is dropped once a block of
//!   the head's chain includes it, or once it fails them. Hold and wait,
//!   versions and nonces are for transactions alone.
//! - **One a fault, one an account.** An AUTH item is keyed by its
//!   account: an authVersion at or below the held one's is refused with
//!   0x2C14 AUTH_VERSION, field 3, as check 7 refuses one at or below the
//!   applied one, and a higher one that passes takes the held one's place.
//!   An account's held item is replaced at most once a head, but by the
//!   holder's own: a second is refused with 0x0382 PENDING_CAP until the
//!   next head. An authorization pays no fee and popDigest binds no
//!   authVersion, so without this one account could re-sign as often as
//!   it liked and every node would forward each.
//!   A FAULTS item is keyed by its fault (the shell's key, the same for
//!   two encodings of one fault): a second item of a held fault is one
//!   item, taken as a copy.
//! - **Before the verdict** ([`Pools::screen`]): everything above but the
//!   verdict, and the bounds below, is decided first, so the shell judges
//!   no item the pools would turn away.
//! - **Selection** ([`Pools::pick`]): AUTH items, then FAULTS items, each
//!   the holder's own and returning items first, then the oldest held,
//!   then the lowest id. An item is taken while its section's item and
//!   byte room and the block's byte room for both sections, each item
//!   with its 4-byte prefix, still hold it; one that doesn't fit is passed
//!   over, and the rest go on. The shell gives the room within the rule
//!   set's section caps and the proposer's reserve (2.4), judges what the
//!   machine picks in order, and asks again past any that fail there.
//!
//! **Bounds of this validator,** not in P61 ([`Limits`]), from the section
//! caps of rule version 1 (2.4: AUTH 8 items and 6,144 bytes a block,
//! FAULTS 4 and 4,096) and the transaction topic's list (64 items and
//! 16,384 bytes a message, at most 4 of them FAULTS items):
//!
//! | Bound | Items | Bytes | Why |
//! | --- | --- | --- | --- |
//! | AUTH, in all | 1,024 | 4 MiB | 128 blocks of AUTH's 8, about an hour of full blocks at 30 s slots; 682 items at AUTH's 6,144-byte cap, 1,651 at 16 keys (2,540 bytes) |
//! | AUTH, one peer | 64 | 256 KiB | one list's items, and 16 lists' bytes |
//! | FAULTS, in all | 256 | 1 MiB | 64 blocks of FAULTS' 4, each at its 4,096-byte cap |
//! | FAULTS, one peer | 8 | 32 KiB | two lists' 4 items, each at the cap |
//! | own and returning | 64 | - | the holder's own authorization and evidence, and items a head move took off the chain |
//!
//! An item counts against the peer that sent it first while it is held.
//! One past a bound is refused with 0x0382 PENDING_CAP, P40's code for a
//! pending cap, as the transactions' mempool refuses one: nothing is
//! evicted, since no pool item pays a fee to rank by. The holder's own
//! items and items a head move took off the chain count only against the
//! last bound. Every node refuses the same returning items past it, so a
//! reorg of more than about five full blocks (12 AUTH and FAULTS items
//! each) drops those items on every node at once; their holders' nodes
//! send them again.
//!
//! **An AUTH item pays no fee** (3.6), so these bounds are the pool's only
//! flood control. What an attacker with many fresh wallets can make it
//! hold:
//! - **Wallets without TDH:** nothing. An item that names keys fails check
//!   9, 0x2C16 AUTH_NO_TDH, with no weight on the current TDH day, and one
//!   that names none fails check 7 unless the account names a key, which
//!   only an applied authorization with TDH did.
//! - **Accounts with TDH:** one item each, at most, since the pool holds
//!   one an account and only above the held and the applied authVersion.
//!   Check 8 lets an account apply one authorization that names keys a
//!   day. A revocation, which names none, is not limited by check 8 but
//!   needs a named key, so an account can have two included a day: one
//!   naming keys and one revoking them. K such accounts hold at most K
//!   items, 64 a peer and 1,024 in all, and proposers drain them at 8 a
//!   block. The pool stays full for about two hours at most, and only as
//!   long as the attacker spends each account's two authorizations of the
//!   day on it.
//! - **Meanwhile** an honest authorization refused for a full pool is sent
//!   again: its node sends it at most once a slot until a block includes
//!   it (the coordinator's answer 14, PLAN 0).
//!
//! The pools hold at most 4 MiB of AUTH items, 1 MiB of FAULTS items and
//! 64 own or returning items of at most 6,144 bytes: 5,636,096 bytes,
//! about 5.6 MB (5.4 MiB).
//!
//! **What judging costs.** An AUTH item's cost is its checks 4 and 5: one
//! secp256k1 recovery, about 50 µs, and a PoP check, two BLS pairings,
//! about 1 ms, for each of up to 16 keys. Its other checks are a few state
//! reads. Judging runs on the driver's thread. The shell bounds it:
//! - [`Pools::screen`] turns away a copy of a held item or fault, an
//!   authVersion at or below the held one, a second replacement in a head
//!   and an item past a bound, before any check.
//! - **Budgets.** A peer's AUTH item is judged in two steps (`shell::run`),
//!   and only the second spends the shared PoP budgets:
//!   1. Its first look, checks 6 to 10 (`AtNext::auth_first`), a few reads
//!      and no signature: at most 128 a pass (`PASS_LOOKS`), each needing
//!      a check left in the sender's bucket. An item it refuses costs the
//!      bucket one check, two for check 9 or 10, and nothing else.
//!   2. Its PoP checks, one a key and one for an item naming none, for its
//!      recovery, from three budgets:
//!      - a token bucket for each peer, 32 checks at once and one more each
//!        second (`PEER_BURST`, `PEER_REFILL_MS`), so no common instant
//!        renews every peer's budget. A peer not met before starts with 8
//!        (`PEER_START`), so new peer IDs buy little;
//!      - 1,024 checks a slot for all peers together (`SLOT_POPS`),
//!        whatever their number. Inbound peers share at most half; the
//!        rest is kept for the peers this node chose, so inbound peers
//!        can't crowd out the outbound ones;
//!      - 48 checks in one of the driver's passes (`PASS_POPS`), so the
//!        next pass's duties are at most about 50 ms late. Past it items
//!        wait, up to 256, inbound peers' at most half, for the next pass
//!        that takes lists or ticks, which takes each once.
//!
//!   Past a bucket or the slot's budget an item is left unjudged, with no
//!   verdict either way, so an honest one is taken later or from another
//!   peer. The holder's own items and those a head move brings back cost
//!   none.
//! - **Check 9 or 10 failing here** (no TDH, or a key the account may not
//!   name) costs the sender's bucket two checks. Its sender judged it at
//!   another head: around a TDH apply or a block naming the key, or to
//!   flood. No list is refused for it, so an honest relay in such a race
//!   loses only budget: 16 such items empty its bucket, which refills in
//!   32 s, in a window of seconds once a day.
//! - A list whose AUTH item fails check 4 or 5 is refused whole, so its
//!   sender loses score for it.
//! - Checks 4 and 5's answers are kept by their bytes (`shell::sigs`), a
//!   held item's pinned while the pools hold it. So a held item judged
//!   again at each head, a copy, and a later authVersion that reuses its
//!   PoPs, since popDigest binds no authVersion, cost lookups. Refused
//!   items' answers are fresh and bounded, and never push a held item's
//!   out.
//!
//! **The numbers.** A node judges at most 1,024 PoP checks a slot, about
//! 1 s of a 30 s slot, at most 48 of them, about 50 ms, in any one pass,
//! whatever the number of peers: 64 inbound and the outbound ones, about
//! 80. Items that fail their first look spend none of it, only their
//! senders' buckets and at most 128 first looks a pass, a few reads each.
//! So a flood of items any account's wallet can make, at a stale
//! authVersion with no signature, can't use up the slot's checks, and
//! inbound peers can use at most half of them. A head judges every held
//! item again, outside the pass's bound: checks 6 to 10's reads and checks
//! 4 and 5's lookups, then the whole item, whose recovery chain-exec
//! computes each time, about 55 ms and the reads for the pools' 1,088
//! AUTH items, once a head.
//!
//! What is left: each item the pools take needs an account with TDH, and
//! each such account gets one item and one replacement a head, so K
//! accounts with TDH can make each node run at most 16·K new PoP checks a
//! head, within the peers' budgets, and 64 items a peer bound what one
//! peer has held at once.
//!
//! Pure: no I/O, clock, threads, floating point or randomness. Maps are
//! ordered and every tie is broken by id, so one sequence of events always
//! gives the same effects. Drops at a head come in id order. An event the
//! machine cannot take whole is reported as [`Effect::Illegal`]: a head
//! that leaves out a held item's verdict keeps that item, and the rest of
//! the head applies.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::codes::{Reject, AUTH_VERSION, FAULT_KIND, PENDING_CAP};
use chain_tx::consensus::{EVIDENCE_PROPOSALS, EVIDENCE_VOTES};
use chain_tx::hash::B32;

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "pools";

/// What an item is held by: its account and authVersion, or its fault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// An AUTH item (8.1): the account it authorizes for, and its
    /// `authVersion`.
    Auth { account: B32, auth_version: u64 },
    /// A FAULTS item (8.5): its `evidenceKind` and the shell's key for its
    /// fault, the same for every encoding of one fault.
    Fault { kind: u16, fault: B32 },
}

/// One pool item, as the machine reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Item {
    /// keccak256 of the pool item's bytes, its wrapper included.
    pub id: B32,
    pub key: Key,
    /// The item's length as its section carries it: the pool item's less
    /// the wrapper's 4 bytes.
    pub bytes: u32,
}

impl Item {
    fn is_auth(&self) -> bool {
        matches!(self.key, Key::Auth { .. })
    }
}

/// Where a copy of an item came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Origin {
    /// A peer, by the shell's key for it.
    Peer(B32),
    /// This validator: the holder's own authorization, or evidence the
    /// node built.
    Own,
    /// A block a head move took off the head's chain.
    Block,
}

impl Origin {
    fn exempt(&self) -> bool {
        !matches!(self, Origin::Peer(_))
    }
}

/// The validator's bounds (the module doc's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub auth_items: usize,
    pub auth_bytes: u64,
    pub peer_auth_items: usize,
    pub peer_auth_bytes: u64,
    pub fault_items: usize,
    pub fault_bytes: u64,
    pub peer_fault_items: usize,
    pub peer_fault_bytes: u64,
    /// Own and returning items, of both kinds.
    pub exempt_items: usize,
}

/// AUTH items held in all.
pub const MAX_AUTH_ITEMS: usize = 1_024;
/// Their bytes, 4 MiB.
pub const MAX_AUTH_BYTES: u64 = 4 << 20;
/// AUTH items one peer may have held: a list's 64.
pub const PEER_AUTH_ITEMS: usize = 64;
/// Their bytes: 16 lists of 16,384.
pub const PEER_AUTH_BYTES: u64 = 256 << 10;
/// FAULTS items held in all: 64 blocks of FAULTS' 4.
pub const MAX_FAULT_ITEMS: usize = 256;
/// Their bytes: 256 items at FAULTS' 4,096.
pub const MAX_FAULT_BYTES: u64 = 1 << 20;
/// FAULTS items one peer may have held: two lists' 4.
pub const PEER_FAULT_ITEMS: usize = 8;
/// Their bytes: 8 items at 4,096.
pub const PEER_FAULT_BYTES: u64 = 32 << 10;
/// Own and returning items held beside the bounds above.
pub const EXEMPT_ITEMS: usize = 64;

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            auth_items: MAX_AUTH_ITEMS,
            auth_bytes: MAX_AUTH_BYTES,
            peer_auth_items: PEER_AUTH_ITEMS,
            peer_auth_bytes: PEER_AUTH_BYTES,
            fault_items: MAX_FAULT_ITEMS,
            fault_bytes: MAX_FAULT_BYTES,
            peer_fault_items: PEER_FAULT_ITEMS,
            peer_fault_bytes: PEER_FAULT_BYTES,
            exempt_items: EXEMPT_ITEMS,
        }
    }
}

/// Room in one section: items, and the sum of their lengths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cap {
    pub items: u32,
    pub bytes: u64,
}

/// The room a pick fills.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Room {
    pub auth: Cap,
    pub faults: Cap,
    /// The block's bytes for both sections' items, each with its 4-byte
    /// prefix.
    pub bytes: u64,
    /// Held items to pass over: those the shell found fail in the block
    /// after the ones before them.
    pub skip: BTreeSet<B32>,
}

/// An event the machine takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A copy of an item, with the shell's verdict at the head. Held: a
    /// forward, then a drop of the AUTH item it supersedes. Else one
    /// refusal, or nothing for a copy of a held item or fault.
    Item { item: Item, verdict: Result<(), Reject>, from: Origin },
    /// A new head: the ids of the pool items the blocks that joined the
    /// head's chain include, and the verdict of every held item at the new
    /// head.
    Head { included: Vec<B32>, verdicts: Vec<(B32, Result<(), Reject>)> },
}

/// Why a held item left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// A block of the head's chain includes it.
    Included,
    /// It fails its checks at the head, with the shell's code.
    Failed(Reject),
    /// A higher authVersion of its account that passes took its place.
    Superseded,
}

impl Dropped {
    pub fn why(&self) -> &'static str {
        match self {
            Dropped::Included => "a block of the head's chain includes it",
            Dropped::Failed(_) => "it no longer passes its checks at the head",
            Dropped::Superseded => "a later authorization of its account took its place",
        }
    }
}

/// An event the machine cannot take whole.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// A head gave no verdict for a held item, which stays held.
    VerdictMissing { id: B32 },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Publish it on the transaction topic.
    Forward(B32),
    /// Refused with P61's code: not held and not forwarded.
    Refuse {
        id: B32,
        reject: Reject,
    },
    /// A held item left.
    Drop {
        id: B32,
        why: Dropped,
    },
    Illegal(Illegal),
}

/// A held item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub item: Item,
    /// Who it counts against.
    pub from: Origin,
    /// When it was held, in the machine's own order.
    pub seq: u64,
}

/// Items and bytes, of one kind.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Use {
    items: usize,
    bytes: u64,
}

impl Use {
    fn add(&mut self, b: u32) {
        self.items += 1;
        self.bytes += u64::from(b);
    }
    fn sub(&mut self, b: u32) {
        self.items -= 1;
        self.bytes -= u64::from(b);
    }
    fn fits(&self, b: u32, items: usize, bytes: u64) -> bool {
        self.items < items && self.bytes + u64::from(b) <= bytes
    }
}

/// One peer's use: AUTH, then FAULTS.
type PeerUse = [Use; 2];

/// The pools' state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pools {
    limits: Limits,
    held: BTreeMap<B32, Held>,
    /// Each account's held AUTH item.
    accounts: BTreeMap<B32, B32>,
    /// Each fault's held FAULTS item.
    faults: BTreeMap<(u16, B32), B32>,
    /// Peer items, by kind, in all.
    counted: PeerUse,
    peers: BTreeMap<B32, PeerUse>,
    exempt: usize,
    seq: u64,
    /// Accounts whose held AUTH item was replaced since the last head:
    /// one replacement an account a head, but the holder's own.
    replaced: BTreeSet<B32>,
}

impl Pools {
    pub fn new(limits: Limits) -> Pools {
        Pools {
            limits,
            held: BTreeMap::new(),
            accounts: BTreeMap::new(),
            faults: BTreeMap::new(),
            counted: PeerUse::default(),
            peers: BTreeMap::new(),
            exempt: 0,
            seq: 0,
            replaced: BTreeSet::new(),
        }
    }

    /// One event.
    pub fn step(mut self, e: Event) -> (Pools, Vec<Effect>) {
        let fx = self.apply(e);
        (self, fx)
    }

    /// One event, in place.
    pub fn apply(&mut self, e: Event) -> Vec<Effect> {
        match e {
            Event::Item { item, verdict, from } => self.offer(item, verdict, from),
            Event::Head { included, verdicts } => self.head(included, verdicts),
        }
    }

    /// What becomes of `item` from `from` whatever its verdict: the
    /// effects that turn it away (a refusal, or none for a copy of a held
    /// item or fault), or `None` when its verdict decides. Changes nothing.
    /// The shell asks before it judges, so an item the pools would turn
    /// away costs no check (the module doc's flood analysis).
    pub fn screen(&self, item: &Item, from: Origin) -> Option<Vec<Effect>> {
        self.admit(item, from).err()
    }

    /// The AUTH item `item` would replace, or the effects that turn it
    /// away: everything `offer` decides before the verdict.
    fn admit(&self, item: &Item, from: Origin) -> Result<Option<B32>, Vec<Effect>> {
        let refuse = |reject| Err(vec![Effect::Refuse { id: item.id, reject }]);
        if self.held.contains_key(&item.id) {
            return Err(vec![]);
        }
        let superseded = match item.key {
            Key::Fault { kind, .. } if kind != EVIDENCE_VOTES && kind != EVIDENCE_PROPOSALS => {
                return refuse(Reject::new(FAULT_KIND));
            }
            Key::Fault { kind, fault } => {
                if self.faults.contains_key(&(kind, fault)) {
                    return Err(vec![]);
                }
                None
            }
            Key::Auth { account, auth_version } => match self.accounts.get(&account) {
                Some(id) => {
                    let held = self.held[id].item.key;
                    if matches!(held, Key::Auth { auth_version: v, .. } if v >= auth_version) {
                        return refuse(Reject::field(AUTH_VERSION, 3, 0));
                    }
                    if from != Origin::Own && self.replaced.contains(&account) {
                        return refuse(Reject::new(PENDING_CAP));
                    }
                    Some(*id)
                }
                None => None,
            },
        };
        if !self.room_for(item, from, superseded) {
            return refuse(Reject::new(PENDING_CAP));
        }
        Ok(superseded)
    }

    fn offer(&mut self, item: Item, verdict: Result<(), Reject>, from: Origin) -> Vec<Effect> {
        let superseded = match self.admit(&item, from) {
            Ok(s) => s,
            Err(fx) => return fx,
        };
        if let Err(r) = verdict {
            return vec![Effect::Refuse { id: item.id, reject: r }];
        }
        let mut fx = vec![Effect::Forward(item.id)];
        if let Some(old) = superseded {
            self.remove(&old);
            if let Key::Auth { account, .. } = item.key {
                self.replaced.insert(account);
            }
            fx.push(Effect::Drop { id: old, why: Dropped::Superseded });
        }
        self.insert(item, from);
        fx
    }

    /// Whether `item` from `from` fits the bounds once `superseded`, the
    /// AUTH item it would replace, is gone.
    fn room_for(&self, item: &Item, from: Origin, superseded: Option<B32>) -> bool {
        let gone = superseded.and_then(|id| self.held.get(&id));
        if from.exempt() {
            let freed = gone.is_some_and(|h| h.from.exempt());
            return self.exempt - usize::from(freed) < self.limits.exempt_items;
        }
        let Origin::Peer(p) = from else { return false };
        let k = usize::from(!item.is_auth());
        let (all_items, all_bytes, peer_items, peer_bytes) = if item.is_auth() {
            (self.limits.auth_items, self.limits.auth_bytes, self.limits.peer_auth_items, self.limits.peer_auth_bytes)
        } else {
            (
                self.limits.fault_items,
                self.limits.fault_bytes,
                self.limits.peer_fault_items,
                self.limits.peer_fault_bytes,
            )
        };
        let mut all = self.counted[k];
        let mut mine = self.peers.get(&p).map_or_else(Use::default, |u| u[k]);
        if let Some(h) = gone {
            if let Origin::Peer(q) = h.from {
                all.sub(h.item.bytes);
                if q == p {
                    mine.sub(h.item.bytes);
                }
            }
        }
        all.fits(item.bytes, all_items, all_bytes) && mine.fits(item.bytes, peer_items, peer_bytes)
    }

    fn insert(&mut self, item: Item, from: Origin) {
        self.seq += 1;
        self.held.insert(item.id, Held { item, from, seq: self.seq });
        match item.key {
            Key::Auth { account, .. } => {
                self.accounts.insert(account, item.id);
            }
            Key::Fault { kind, fault } => {
                self.faults.insert((kind, fault), item.id);
            }
        }
        match from {
            Origin::Peer(p) => {
                let k = usize::from(!item.is_auth());
                self.counted[k].add(item.bytes);
                self.peers.entry(p).or_default()[k].add(item.bytes);
            }
            Origin::Own | Origin::Block => self.exempt += 1,
        }
    }

    fn remove(&mut self, id: &B32) -> Option<Held> {
        let h = self.held.remove(id)?;
        match h.item.key {
            Key::Auth { account, .. } => {
                self.accounts.remove(&account);
            }
            Key::Fault { kind, fault } => {
                self.faults.remove(&(kind, fault));
            }
        }
        match h.from {
            Origin::Peer(p) => {
                let k = usize::from(!h.item.is_auth());
                self.counted[k].sub(h.item.bytes);
                if let Some(u) = self.peers.get_mut(&p) {
                    u[k].sub(h.item.bytes);
                    if u.iter().all(|x| x.items == 0) {
                        self.peers.remove(&p);
                    }
                }
            }
            Origin::Own | Origin::Block => self.exempt -= 1,
        }
        Some(h)
    }

    fn head(&mut self, included: Vec<B32>, verdicts: Vec<(B32, Result<(), Reject>)>) -> Vec<Effect> {
        self.replaced.clear();
        let included: BTreeSet<B32> = included.into_iter().collect();
        let verdicts: BTreeMap<B32, Result<(), Reject>> = verdicts.into_iter().collect();
        let mut fx = Vec::new();
        let mut gone = Vec::new();
        for id in self.held.keys() {
            if included.contains(id) {
                gone.push((*id, Dropped::Included));
                continue;
            }
            match verdicts.get(id) {
                Some(Ok(())) => {}
                Some(Err(r)) => gone.push((*id, Dropped::Failed(*r))),
                None => fx.push(Effect::Illegal(Illegal::VerdictMissing { id: *id })),
            }
        }
        for (id, why) in gone {
            self.remove(&id);
            fx.push(Effect::Drop { id, why });
        }
        fx
    }

    /// The items for a block, in order: AUTH's, then FAULTS' (the module
    /// doc's selection). Changes nothing.
    pub fn pick(&self, room: &Room) -> (Vec<B32>, Vec<B32>) {
        let mut order: Vec<&Held> = self.held.values().filter(|h| !room.skip.contains(&h.item.id)).collect();
        order.sort_by_key(|h| (!h.from.exempt(), h.seq, h.item.id));
        let mut bytes = 0u64;
        let mut take = |auth: bool, cap: Cap| -> Vec<B32> {
            let (mut n, mut b) = (0u32, 0u64);
            let mut out = Vec::new();
            for h in order.iter().filter(|h| h.item.is_auth() == auth) {
                let len = u64::from(h.item.bytes);
                if n < cap.items && b + len <= cap.bytes && bytes + len + 4 <= room.bytes {
                    n += 1;
                    b += len;
                    bytes += len + 4;
                    out.push(h.item.id);
                }
            }
            out
        };
        let auth = take(true, room.auth);
        let faults = take(false, room.faults);
        (auth, faults)
    }

    /// The bounds.
    pub fn limits(&self) -> Limits {
        self.limits
    }

    /// A held item.
    pub fn get(&self, id: &B32) -> Option<&Held> {
        self.held.get(id)
    }

    /// Every held item, by id.
    pub fn held(&self) -> impl Iterator<Item = &Held> {
        self.held.values()
    }

    /// The number of held items.
    pub fn len(&self) -> usize {
        self.held.len()
    }

    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }

    /// The held AUTH item of an account.
    pub fn of_account(&self, account: &B32) -> Option<&Held> {
        self.held.get(self.accounts.get(account)?)
    }

    /// The held FAULTS item of a fault, by the shell's key for it.
    pub fn of_fault(&self, kind: u16, fault: &B32) -> Option<&Held> {
        self.held.get(self.faults.get(&(kind, *fault))?)
    }

    /// Whether a FAULTS item of this fault is held.
    pub fn holds_fault(&self, kind: u16, fault: &B32) -> bool {
        self.faults.contains_key(&(kind, *fault))
    }

    /// Checks that the state is whole: each index holds exactly the held
    /// items of its kind, the counts are the sums, and the bounds hold.
    pub fn check(&self) -> Result<(), String> {
        let mut counted = PeerUse::default();
        let mut peers: BTreeMap<B32, PeerUse> = BTreeMap::new();
        let mut exempt = 0usize;
        let (mut accounts, mut faults) = (0usize, 0usize);
        for (id, h) in &self.held {
            if h.item.id != *id {
                return Err("an item held under another id".into());
            }
            match h.item.key {
                Key::Auth { account, .. } => {
                    accounts += 1;
                    if self.accounts.get(&account) != Some(id) {
                        return Err("an AUTH item its account doesn't name".into());
                    }
                }
                Key::Fault { kind, fault } => {
                    faults += 1;
                    if kind != EVIDENCE_VOTES && kind != EVIDENCE_PROPOSALS {
                        return Err("a FAULTS item of kind 3 or 4 held".into());
                    }
                    if self.faults.get(&(kind, fault)) != Some(id) {
                        return Err("a FAULTS item its fault doesn't name".into());
                    }
                }
            }
            match h.from {
                Origin::Peer(p) => {
                    let k = usize::from(!h.item.is_auth());
                    counted[k].add(h.item.bytes);
                    peers.entry(p).or_default()[k].add(h.item.bytes);
                }
                _ => exempt += 1,
            }
        }
        if accounts != self.accounts.len() || faults != self.faults.len() {
            return Err("an index names an item not held".into());
        }
        if counted != self.counted || peers != self.peers || exempt != self.exempt {
            return Err("a count is stale".into());
        }
        let l = &self.limits;
        let within = |u: &Use, items: usize, bytes: u64| u.items <= items && u.bytes <= bytes;
        if !within(&counted[0], l.auth_items, l.auth_bytes) || !within(&counted[1], l.fault_items, l.fault_bytes) {
            return Err("past a bound in all".into());
        }
        for u in peers.values() {
            if !within(&u[0], l.peer_auth_items, l.peer_auth_bytes)
                || !within(&u[1], l.peer_fault_items, l.peer_fault_bytes)
            {
                return Err("a peer past its bound".into());
            }
        }
        if exempt > l.exempt_items {
            return Err("past the own and returning bound".into());
        }
        Ok(())
    }
}
