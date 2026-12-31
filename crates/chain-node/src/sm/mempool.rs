//! The mempool (CHAIN-SPEC 6.5) as a pure state machine. It decides which
//! signed transactions this validator holds and forwards, and which it
//! refuses or drops. It also picks the transactions for a block, in order.
//! Each validator's mempool is its own; nothing here decides whether a
//! block is valid.
//!
//! The machine reads only a transaction's envelope fields: its txId,
//! namespace, nonce, `maxFee`, `tipPerRU`, size, `maxWork` and `expiresAt`.
//! It never reads state. The shell reads state for it:
//! - **With each transaction** the shell gives the namespace's next nonce
//!   and its verdict on admission, the nonce left out (1.5). It judges
//!   against the state at this validator's next slot, after the lower
//!   nonces the mempool holds in that namespace. Each lower nonce counts
//!   at its highest-ranked version ([`Mempool::versions`]), in nonce order
//!   (6.5's entry).
//! - **With each new head** it gives the next nonce of every namespace the
//!   mempool holds. It also gives the base fees `b1` (bytes) and `b2` (RU)
//!   for the next slot, the slot's start and the rule values in force
//!   there. And it lists the held transactions no longer admissible but
//!   for the nonce. For that it re-judges every namespace whose state
//!   changed. When `b1` or `b2` rose, it re-judges every held transaction.
//!   A higher base fee raises `worst` and `reserve` (6.3), so `maxFee` can
//!   fall below `worst`, or a balance below `reserve`, in any namespace.
//! - **When a nonce's highest-ranked version changes** between heads, the
//!   namespace's higher nonces are judged after a different reserve. That
//!   happens when a new version ranks first or fills a gap, and when
//!   [`Event::Inadmissible`] drops the first. The machine says so with
//!   [`Effect::Rejudge`], and the shell answers with
//!   [`Event::Inadmissible`] for those no longer admissible.
//!
//! The rules, from 6.5:
//! - **Entry.** A transaction's nonce must be at least its namespace's
//!   next and below `next + nonceWindow` (0x0301 and 0x0381, 1.7). The
//!   shell must find it admissible but for the nonce. One that fails
//!   either is refused with that code.
//! - **Versions of one nonce** follow chain-tx's rule
//!   ([`chain_tx::mempool::NonceVersions`]): at most four held, eight
//!   accepted until none is held again, and 0x0383 for a version refused.
//!   A held version is forwarded. The held versions a new one beats are
//!   dropped as replaced, and so is the lowest when five would be held.
//! - **Contested nonces:** two or more held versions. Each is forwarded,
//!   and none is proposed until a version that beats every one arrives.
//!   Eviction takes a contested nonce whole, never one version of it.
//! - **Leaving.** At each head a transaction leaves when its namespace's
//!   next passes its nonce, or when the next slot's time reaches its
//!   `expiresAt`. It also leaves when it is no longer admissible but for
//!   the nonce (chain-tx's [`chain_tx::mempool::leaves`]). A transaction
//!   whose nonce is at or past `next + nonceWindow` leaves too. That
//!   happens after a reorg lowers next or a rule change narrows the
//!   window. A tick drops the transactions the next slot's time has
//!   expired.
//! - **Hold and wait.** A transaction may be proposed only once `holdMs`
//!   plus its own wait have passed since its hold started. The hold starts
//!   at its first copy from a peer this validator chose (an outbound mesh
//!   peer or a session peer). For the holder's own transaction it starts
//!   when this validator sends it. A transaction that has come only from
//!   inbound peers starts no clock. The wait is uniform over 0 to
//!   `holdRandomWaitMs`: keccak256 of the validator's secret and the txId,
//!   read as a 256-bit number, modulo `holdRandomWaitMs + 1` ([`wait_ms`]).
//!   It is drawn when the transaction enters, under the value in force
//!   then. The sum stops at the largest u64 time, which no clock reaches.
//! - **Selection** ([`Mempool::select`]), for a block at a slot's time,
//!   with item, byte and RU budgets. Each namespace goes lowest nonce
//!   first: a nonce is taken only after every lower pending one. So a
//!   namespace starts at its next. It stops at a gap, a contested nonce or
//!   a transaction still held back. It also stops at one expired at the
//!   slot, or one whose `maxFee` no longer covers `worst` at the head's
//!   base fees (6.3's check 2). Across namespaces the highest payable tip
//!   goes first ([`payable_tip`]), then the earliest eligible time, then
//!   the lowest txId. A transaction counts its size against the byte
//!   budget and its `maxWork` against the RU budget, the most it can use
//!   (6.3's block budget). One that does not fit what is left is passed
//!   over, and with it its namespace's higher nonces. The rest go on until
//!   nothing more fits.
//!
//! The payable tip is `tipPerRU` capped by what `maxFee` leaves over
//! `worst`, per RU of `maxWork`. Ranking by `tipPerRU` alone would let a
//! huge tip that `maxFee` cannot pay outrank every paying transaction.
//!
//! A copy of a held transaction changes only where its hold counts from,
//! and is not forwarded again.
//!
//! **Bounds of this validator,** not in P61 ([`Cfg`]):
//! - at most [`MAX_TXS`] (8,192) transactions and [`MAX_BYTES`] (32 MiB)
//!   of their bytes;
//! - at most `nonceWindow` nonces per namespace, which the entry window
//!   already gives, with at most four versions each.
//!
//! When a new transaction would pass a bound, the machine evicts held
//! transactions until it fits. It evicts only a namespace's highest held
//! nonce, with every version of it, so no nonce a higher one depends on
//! goes and no contested nonce is split. Namespaces that cannot be
//! proposed as they are go first: one holding a contested nonce, or whose
//! held nonces do not run unbroken from its next. Then the lowest-ranked
//! go first, each namespace at its top nonce's highest-ranked version:
//! the lowest payable tip, then the latest eligible time (no hold start
//! counts as latest), then the highest txId.
//! The holder's own transactions are exempt while the mempool holds at
//! most [`OWN_EXEMPT`] (16) of them. Eviction never takes their number
//! below that.
//!
//! The plan is made before anything changes. Sometimes the plan would
//! take a version of the new transaction's own nonce, the new one
//! included, or nothing more may go. Then the new transaction is refused
//! with 0x0382 PENDING_CAP, P40's mempool-only code for a pending cap,
//! reused here, and the mempool stays as it was.
//!
//! The AUTH and FAULTS pool items are [`pools`]' own machine, beside this
//! one: they have no nonces, versions or hold.
//!
//! **Key-epoch slots** (P61 "Private groups" and 6.5; [`key_epoch`]). A
//! private group's epoch key's KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL
//! spend no Nonce record: the shell keeps each in a slot namespace of its
//! group, the commit of epoch n at nonce n of `(g, COMMITS, 0)` and the
//! proposal (n, i) at nonce `8n + i` of `(g, PROPOSALS, 0)`, their nexts
//! the group's epoch and `8 x epoch +` its proposal count; a proposal above
//! a gap waits for its lower indices as a nonce does, the shell judging it
//! as if they had landed. Such a slot is exempt from the versions and the
//! contested rule, since with no tip no version could beat another: the
//! first entry held keeps it, and a second is refused 0x0383
//! REPLACEMENT_UNDERPRICED and not forwarded. A held entry leaves as any
//! held transaction does, when its next passes it or the shell finds it no
//! longer admissible; a block's selection puts each group's proposals
//! before its commit. The joiner form of KEY_EPOCH_COMMIT is a wallet's,
//! held in p's own namespace, never in a slot.
//!
//! Pure: no I/O, clock, threads, floating point or randomness; the wait
//! is a keyed hash. Maps are ordered and every tie is broken by txId, so
//! one secret and one sequence of events always give the same effects.
//! Drops at a head, a tick or a re-judging come in txId order. A
//! transaction event the machine cannot take is reported as
//! [`Effect::Illegal`] and changes nothing. A head that leaves out a held
//! namespace is reported too; the rest of the head applies, and that
//! namespace keeps its next.

pub mod pools;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::ops::Bound::{Excluded, Unbounded};

use chain_tx::codes::{Reject, PENDING_CAP, REPLACEMENT_UNDERPRICED};
use chain_tx::hash::{keccak256_parts, B32};
use chain_tx::mempool::{leaves, window_check, Leaves, NonceVersions, Version};

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "mempool";

/// Private groups' key-epoch slots (P61 "Private groups" and 6.5): a
/// private group's epoch key's entries, held in slot namespaces of their
/// group whose keyId is one of two markers no key has (the module doc).
///
/// 6.5 holds them only for the group's current epoch n. The machine would
/// hold an entry above a slot's next as it holds a nonce above a gap, but
/// none reaches it: the shell judges each entry before offering it, a
/// commit after the group's held proposals alone and never after a held
/// commit (`shell::run`'s `lower`), so an entry for epoch n + 1 or later
/// meets the head's group of epoch n and fails there: signed with a later
/// epoch's key, at step 8 (0x0206, the keyId not the group's commitKey's);
/// with epoch n's, at step 9's `nonce == epoch` (0x0301). It is refused,
/// not held. When a commit moves the epoch, the held entries of n leave as
/// their slots' nexts pass them.
pub mod key_epoch {
    use std::collections::BTreeMap;

    use super::Namespace;
    use chain_tx::hash::B32;

    /// The keyId of a group's commits slot namespace `(g, COMMITS, 0)`:
    /// the commit of epoch n at nonce n.
    pub const COMMITS: B32 = [0xec; 32];
    /// The keyId of a group's proposals slot namespace `(g, PROPOSALS,
    /// 0)`: proposal i of epoch n at nonce `8n + i`.
    pub const PROPOSALS: B32 = [0xe8; 32];

    /// Group g's commits slot namespace.
    pub fn commits(g: &B32) -> Namespace {
        Namespace { principal: *g, key_id: COMMITS, lane: 0 }
    }

    /// Group g's proposals slot namespace.
    pub fn proposals(g: &B32) -> Namespace {
        Namespace { principal: *g, key_id: PROPOSALS, lane: 0 }
    }

    /// Proposal `i` of epoch `n`'s slot: `8n + i`.
    pub fn proposal_slot(n: u64, i: u64) -> u64 {
        n.saturating_mul(8).saturating_add(i)
    }

    /// Whether `ns` is a key-epoch slot namespace.
    pub fn is_slot(ns: &Namespace) -> bool {
        ns.lane == 0 && (ns.key_id == COMMITS || ns.key_id == PROPOSALS)
    }

    /// Whether `ns` is a group's commits slot namespace.
    pub fn is_commits(ns: &Namespace) -> bool {
        ns.lane == 0 && ns.key_id == COMMITS
    }

    /// Whether `ns` is a group's proposals slot namespace.
    pub fn is_proposals(ns: &Namespace) -> bool {
        ns.lane == 0 && ns.key_id == PROPOSALS
    }

    /// The slot an epoch key's entry of group `g` takes (6.5): a commit of
    /// epoch `nonce` (`index` None) at that nonce in the group's commits
    /// slots, proposal `index` of epoch `nonce` at `8 nonce + index` in its
    /// proposals slots.
    pub fn slot_of(g: &B32, nonce: u64, index: Option<u16>) -> (Namespace, u64) {
        match index {
            None => (commits(g), nonce),
            Some(i) => (proposals(g), proposal_slot(nonce, u64::from(i))),
        }
    }

    /// A slot namespace's next (6.5), from its group's epoch and that
    /// epoch's proposal count (`at`): the commits slots' the epoch, the
    /// proposals slots' the slot after the epoch's proposals; 0 for a handle
    /// with no group (`at` None), whose entries admission refuses (0x2510).
    pub fn next_of(ns: &Namespace, at: Option<(u32, u16)>) -> u64 {
        let Some((epoch, proposals)) = at else { return 0 };
        match is_commits(ns) {
            true => u64::from(epoch),
            false => proposal_slot(u64::from(epoch), u64::from(proposals)),
        }
    }

    /// 6.5's joiner form: a proposer that holds a group's epoch key's
    /// commit and a joiner's commit for that group includes the epoch key's
    /// first; the joiner's, after it, fails 0x2513 at its sender's cost.
    /// Each joiner's commit picked before its group's epoch key's commit
    /// (`joiner_of` names a joiner's group, `ns_of` each pick's namespace)
    /// moves to just after that commit, with every later pick of the
    /// joiner's namespace before it, so a namespace's nonces keep their
    /// order. Nothing else moves, and the set is the same.
    pub fn joiners_after_commits(
        out: &[B32],
        ns_of: impl Fn(&B32) -> Option<Namespace>,
        joiner_of: impl Fn(&B32) -> Option<B32>,
    ) -> Vec<B32> {
        let mut commit_at: BTreeMap<B32, usize> = BTreeMap::new();
        for (i, id) in out.iter().enumerate() {
            if let Some(ns) = ns_of(id).filter(is_commits) {
                commit_at.insert(ns.principal, i);
            }
        }
        if commit_at.is_empty() {
            return out.to_vec();
        }
        // Each group's moved picks in order, and the namespaces moving with
        // them until the group's commit.
        let mut waiting: BTreeMap<B32, Vec<B32>> = BTreeMap::new();
        let mut moving: BTreeMap<Namespace, B32> = BTreeMap::new();
        let mut res = Vec::with_capacity(out.len());
        for (i, id) in out.iter().enumerate() {
            let ns = ns_of(id);
            let group = match ns.and_then(|n| moving.get(&n).copied()) {
                Some(g) => Some(g),
                None => joiner_of(id).filter(|g| commit_at.get(g).is_some_and(|&j| j > i)),
            };
            if let Some(g) = group {
                if let Some(n) = ns {
                    moving.insert(n, g);
                }
                waiting.entry(g).or_default().push(*id);
                continue;
            }
            res.push(*id);
            if let Some(n) = ns.filter(is_commits) {
                res.extend(waiting.remove(&n.principal).unwrap_or_default());
                moving.retain(|_, g| *g != n.principal);
            }
        }
        // Each group's commit releases its waiting picks; none is left.
        res.extend(waiting.into_values().flatten());
        res
    }
}

/// A nonce namespace (CHAIN-SPEC 1.7): principal, keyId and lane. An
/// address account's is (zero, its wallet's address word, lane).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Namespace {
    pub principal: B32,
    pub key_id: B32,
    pub lane: u8,
}

/// The envelope fields of one SignedTx: all the machine reads of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tx {
    pub tx_id: B32,
    pub ns: Namespace,
    pub nonce: u64,
    pub max_fee: u128,
    pub tip_per_ru: u128,
    /// The SignedTx's length in bytes: its TXS item.
    pub bytes: u32,
    /// `maxWork`: the most RU it can use.
    pub max_work: u64,
    pub expires_at: u64,
}

impl Tx {
    fn version(&self) -> Version {
        Version { tx_id: self.tx_id, max_fee: self.max_fee, tip_per_ru: self.tip_per_ru }
    }

    /// 6.3's `worst = len x b1 + maxWork x b2`; None past u128, which no
    /// `maxFee` covers.
    fn worst(&self, b1: u128, b2: u128) -> Option<u128> {
        u128::from(self.bytes).checked_mul(b1)?.checked_add(u128::from(self.max_work).checked_mul(b2)?)
    }

    /// `maxFee >= worst` (6.3's fee coverage, check 2).
    fn covered(&self, b1: u128, b2: u128) -> bool {
        self.worst(b1, b2).is_some_and(|w| self.max_fee >= w)
    }
}

/// The tip per RU a transaction can pay at base fees `b1` and `b2`. It is
/// the `tipPerRU`, capped by what `maxFee` leaves over `worst` per RU of
/// `maxWork`: 6.3's `tipRoom` with `ruUsed = maxWork`. It is 0 when
/// `maxFee` does not cover `worst`, or `maxWork` is 0.
pub fn payable_tip(tx: &Tx, b1: u128, b2: u128) -> u128 {
    match tx.worst(b1, b2) {
        Some(w) if tx.max_work > 0 && tx.max_fee >= w => tx.tip_per_ru.min((tx.max_fee - w) / u128::from(tx.max_work)),
        _ => 0,
    }
}

/// Where a copy of a transaction came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// A peer this validator chose: an outbound mesh peer or a session
    /// peer.
    Chosen,
    /// A peer that connected in.
    Inbound,
    /// This validator's holder: the validator sends it now.
    Own,
}

/// The rule values the machine reads (CHAIN-SPEC 3.2), as in force at the
/// validator's next slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rules {
    /// 0x0604: nonces a namespace may hold from next, next included.
    pub nonce_window: u16,
    /// 0x0301: the hold time.
    pub hold_ms: u32,
    /// 0x030A: the most of the random wait added to the hold.
    pub hold_random_wait_ms: u32,
}

impl From<&chain_tx::Rules> for Rules {
    fn from(r: &chain_tx::Rules) -> Rules {
        Rules { nonce_window: r.nonce_window, hold_ms: r.hold_ms, hold_random_wait_ms: r.hold_random_wait_ms }
    }
}

/// The most transactions a validator holds (its own bound, not in P61).
pub const MAX_TXS: usize = 8_192;

/// The most bytes of transactions a validator holds, 32 MiB.
pub const MAX_BYTES: u64 = 32 << 20;

/// The holder's own transactions eviction never takes while the mempool
/// holds this many or fewer of them.
pub const OWN_EXEMPT: usize = 16;

/// The validator's own settings, fixed when the machine is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// The key of the hold's random wait. The validator keeps it to
    /// itself, so no peer can tell when a transaction becomes eligible
    /// here.
    pub secret: B32,
    /// The most transactions held.
    pub max_txs: usize,
    /// The most bytes held.
    pub max_bytes: u64,
    /// The holder's own transactions exempt from eviction.
    pub own_exempt: usize,
}

impl Cfg {
    /// The bounds [`MAX_TXS`], [`MAX_BYTES`] and [`OWN_EXEMPT`].
    pub fn new(secret: B32) -> Cfg {
        Cfg { secret, max_txs: MAX_TXS, max_bytes: MAX_BYTES, own_exempt: OWN_EXEMPT }
    }
}

/// A block's room for transactions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub items: u32,
    pub bytes: u64,
    pub ru: u64,
}

impl Budget {
    /// This use plus one transaction; None past the integers.
    fn add(&self, tx: &Tx) -> Option<Budget> {
        Some(Budget {
            items: self.items.checked_add(1)?,
            bytes: self.bytes.checked_add(u64::from(tx.bytes))?,
            ru: self.ru.checked_add(tx.max_work)?,
        })
    }
}

/// The wait added to `holdMs` for one transaction: keccak256 of `secret`
/// and `tx_id`, as a big-endian 256-bit number, modulo `max + 1`.
pub fn wait_ms(secret: &B32, tx_id: &B32, max: u32) -> u32 {
    let m = u64::from(max) + 1;
    let h = keccak256_parts(&[secret, tx_id]);
    // r < m <= 2^32, so r * 256 + 255 fits u64.
    let r = h.iter().fold(0u64, |r, b| (r * 256 + u64::from(*b)) % m);
    r as u32
}

/// What the shell reads at a new head, for the validator's next slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    /// The next nonce of each namespace the mempool holds
    /// ([`Mempool::namespaces`]).
    pub nexts: Vec<(Namespace, u64)>,
    /// The bytes base fee of TXS (resource 1).
    pub b1: u128,
    /// The RU base fee of TXS (resource 2).
    pub b2: u128,
    /// The slot's start time.
    pub slot_ms: u64,
    pub rules: Rules,
    /// Held transactions no longer admissible but for the nonce, each with
    /// the code the shell found. The shell re-judges every namespace whose
    /// state changed, and every held transaction when `b1` or `b2` rose.
    pub inadmissible: Vec<(B32, Reject)>,
}

/// An event the machine takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A copy of a transaction, from the network or this validator's
    /// holder. Held: a forward, then a drop for each version it replaced
    /// and each transaction evicted for it, then a [`Effect::Rejudge`] when
    /// it changed its nonce's highest-ranked version below held nonces.
    /// Else one refusal, or nothing for a copy of a held one.
    Tx {
        tx: Tx,
        /// The namespace's next nonce at the validator's next slot.
        next: u64,
        /// Admission against the state at the validator's next slot, the
        /// nonce left out. The shell judges after the lower nonces the
        /// mempool holds in the namespace, each at its highest-ranked
        /// version, in nonce order.
        verdict: Result<(), Reject>,
        from: Source,
        now_ms: u64,
    },
    /// A new head.
    Head(Head),
    /// The shell's answer to [`Effect::Rejudge`]: held transactions no
    /// longer admissible but for the nonce, each with its code. Each is
    /// dropped, in txId order; a txId not held is passed over. Then a
    /// [`Effect::Rejudge`] for each namespace where a dropped one was its
    /// nonce's highest-ranked version below held nonces.
    Inadmissible(Vec<(B32, Reject)>),
    /// The clock moved: `slot_ms` is the validator's next slot's start
    /// time.
    Tick { slot_ms: u64 },
    /// A proposer asks for transactions, at `now_ms`, for a block at the
    /// slot starting at `slot_ms`. It changes nothing.
    Block { now_ms: u64, slot_ms: u64, budget: Budget },
}

/// Why a held transaction left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dropped {
    /// Its namespace's next passed its nonce: a block included it, another
    /// version of its nonce or a NONCE_SKIP.
    NextPassed,
    /// The next slot's time reached its `expiresAt`.
    Expired,
    /// No longer admissible but for the nonce, with the shell's code.
    Inadmissible(Reject),
    /// A version that beats it arrived, or one that ranks above it when
    /// five would be held.
    Replaced,
    /// Its nonce is at or past `next + nonceWindow`.
    OutsideWindow,
    /// Evicted for a higher-ranked transaction under the validator's
    /// bounds.
    Evicted,
}

impl Dropped {
    /// The words for it; the three ways of 6.5's leaving are chain-tx's.
    pub fn why(&self) -> &'static str {
        match self {
            Dropped::NextPassed => Leaves::NextPassed.why(),
            Dropped::Expired => Leaves::Expired.why(),
            Dropped::Inadmissible(_) => Leaves::Inadmissible.why(),
            Dropped::Replaced => "a version that beats it, or ranks above it among five, arrived",
            Dropped::OutsideWindow => "its nonce is past the namespace's entry window",
            Dropped::Evicted => "the mempool was full and a higher-ranked transaction came",
        }
    }
}

/// An event the machine cannot take, or part of one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Illegal {
    /// A transaction's next nonce differs from the one the machine holds
    /// for its namespace since the last head: the shell read another
    /// state. The event changes nothing.
    NextDiffers { ns: Namespace, held: u64, given: u64 },
    /// A head left out a namespace the mempool holds. That namespace keeps
    /// its next; the rest of the head applies.
    NextMissing { ns: Namespace },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Send it on the transaction topic.
    Forward(B32),
    /// Refused with P61's code: not held and not forwarded.
    Refuse {
        tx_id: B32,
        reject: Reject,
    },
    /// A held transaction left.
    Drop {
        tx_id: B32,
        why: Dropped,
    },
    /// Re-judge the namespace's held nonces above `above`, then send
    /// [`Event::Inadmissible`] with those no longer admissible: the
    /// highest-ranked version of `above` changed, and with it the
    /// reserves they are judged after.
    Rejudge {
        ns: Namespace,
        above: u64,
    },
    /// The transactions for the block, in order.
    Block(Vec<B32>),
    Illegal(Illegal),
}

/// A held transaction and where its hold counts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    pub tx: Tx,
    /// This validator's holder sent it.
    pub own: bool,
    /// When its hold started: its first copy from a chosen peer, or when
    /// this validator sent it for its holder. None while it has come only
    /// from inbound peers.
    pub since_ms: Option<u64>,
    /// Its random wait.
    pub wait_ms: u32,
}

impl Held {
    /// Its hold start plus its wait; `u64::MAX` with no start. Eligible
    /// times are this plus one `holdMs`, so they come in this order.
    fn clock(&self) -> u64 {
        self.since_ms.map_or(u64::MAX, |s| s.saturating_add(u64::from(self.wait_ms)))
    }

    /// Where selection puts it at base fees `b1` and `b2`: greater goes
    /// first.
    fn rank(&self, b1: u128, b2: u128) -> Rank {
        Rank { tip: payable_tip(&self.tx, b1, b2), clock: Reverse(self.clock()), id: Reverse(self.tx.tx_id) }
    }
}

/// Selection's order: the highest payable tip, then the earliest eligible
/// time, then the lowest txId. Selection takes the greatest first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Rank {
    tip: u128,
    clock: Reverse<u64>,
    id: Reverse<B32>,
}

/// A namespace's highest held nonce, all its versions, as eviction sees
/// it. Eviction takes the least first: namespaces that cannot be proposed
/// as they are (`open` false) before the others, then by the top nonce's
/// highest-ranked version. A namespace is open when no nonce of it is
/// contested and its held nonces run unbroken from its next.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Unit {
    open: bool,
    best: Rank,
    ns: Namespace,
}

/// One namespace: its next nonce, the versions held of each nonce, and
/// its entry in the eviction index.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Space {
    next: u64,
    nonces: BTreeMap<u64, NonceVersions>,
    unit: Option<Unit>,
}

/// One namespace's held txIds by nonce, each nonce's in rank order, as an
/// eviction plan sees it.
type Plan = BTreeMap<u64, Vec<B32>>;

/// A namespace's eviction unit from its next and its held txIds, and how
/// many of the top nonce's versions are the holder's own.
fn unit_of<'a>(
    ns: Namespace,
    next: u64,
    plan: &Plan,
    get: impl Fn(&B32) -> Option<&'a Held>,
    b1: u128,
    b2: u128,
) -> Option<(Unit, usize)> {
    let (&low, _) = plan.first_key_value()?;
    let (&high, top) = plan.last_key_value()?;
    let best = top.iter().filter_map(&get).map(|h| h.rank(b1, b2)).max()?;
    let own = top.iter().filter_map(&get).filter(|h| h.own).count();
    let unbroken = low == next && u128::from(high - low) + 1 == plan.len() as u128;
    let open = unbroken && plan.values().all(|ids| ids.len() < 2);
    Some((Unit { open, best, ns }, own))
}

/// The mempool's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mempool {
    cfg: Cfg,
    rules: Rules,
    b1: u128,
    b2: u128,
    txs: BTreeMap<B32, Held>,
    spaces: BTreeMap<Namespace, Space>,
    bytes: u64,
    /// The holder's own transactions held.
    own: usize,
    /// Each namespace's eviction unit.
    units: BTreeSet<Unit>,
}

impl Mempool {
    /// An empty mempool under `rules`, at base fees `b1` and `b2`.
    pub fn new(cfg: Cfg, rules: Rules, b1: u128, b2: u128) -> Mempool {
        Mempool {
            cfg,
            rules,
            b1,
            b2,
            txs: BTreeMap::new(),
            spaces: BTreeMap::new(),
            bytes: 0,
            own: 0,
            units: BTreeSet::new(),
        }
    }

    /// One event.
    pub fn step(mut self, e: Event) -> (Mempool, Vec<Effect>) {
        let fx = self.apply(e);
        (self, fx)
    }

    /// One event, in place.
    pub fn apply(&mut self, e: Event) -> Vec<Effect> {
        match e {
            Event::Tx { tx, next, verdict, from, now_ms } => self.offer(tx, next, verdict, from, now_ms),
            Event::Head(h) => self.head(h),
            Event::Inadmissible(list) => self.inadmissible(list),
            Event::Tick { slot_ms } => {
                self.leave_where(|h, _| (h.tx.expires_at <= slot_ms).then_some(Dropped::Expired))
            }
            Event::Block { now_ms, slot_ms, budget } => vec![Effect::Block(self.select(now_ms, slot_ms, budget))],
        }
    }

    fn offer(&mut self, tx: Tx, next: u64, verdict: Result<(), Reject>, from: Source, now: u64) -> Vec<Effect> {
        let refuse = |reject| vec![Effect::Refuse { tx_id: tx.tx_id, reject }];
        if let Some(h) = self.txs.get_mut(&tx.tx_id) {
            if from != Source::Inbound && h.since_ms.is_none() {
                h.since_ms = Some(now);
            }
            if from == Source::Own && !h.own {
                h.own = true;
                self.own += 1;
            }
            let ns = h.tx.ns;
            self.reindex(&ns);
            return vec![];
        }
        let space = self.spaces.get(&tx.ns);
        if let Some(s) = space.filter(|s| s.next != next) {
            return vec![Effect::Illegal(Illegal::NextDiffers { ns: tx.ns, held: s.next, given: next })];
        }
        if let Err(r) = window_check(tx.nonce, next, u64::from(self.rules.nonce_window)) {
            return refuse(r);
        }
        if let Err(r) = verdict {
            return refuse(r);
        }
        let before = space.and_then(|s| s.nonces.get(&tx.nonce)).cloned().unwrap_or_default();
        // Private groups (P61, 6.5): a key-epoch slot keeps the first entry
        // held; no version replaces it or contests it.
        if key_epoch::is_slot(&tx.ns) && !before.held.is_empty() {
            return refuse(Reject::new(REPLACEMENT_UNDERPRICED));
        }
        let after = match before.offer(tx.version(), self.b2) {
            Ok(after) => after,
            Err(u) => return refuse(u.reject()),
        };
        let replaced: Vec<B32> =
            before.held.iter().map(|v| v.tx_id).filter(|id| !after.held.iter().any(|v| v.tx_id == *id)).collect();
        let new = Held {
            tx,
            own: from == Source::Own,
            since_ms: (from != Source::Inbound).then_some(now),
            wait_ms: wait_ms(&self.cfg.secret, &tx.tx_id, self.rules.hold_random_wait_ms),
        };
        let Some(evicted) = self.room_for(&new, next, &after, &replaced) else {
            return refuse(Reject::new(PENDING_CAP));
        };
        let top_changed = after.held.first().map(|v| v.tx_id) != before.held.first().map(|v| v.tx_id);
        self.spaces.entry(tx.ns).or_insert_with(|| Space { next, ..Space::default() }).nonces.insert(tx.nonce, after);
        self.txs.insert(tx.tx_id, new);
        self.bytes += u64::from(tx.bytes);
        self.own += usize::from(new.own);
        self.reindex(&tx.ns);
        let mut fx = vec![Effect::Forward(tx.tx_id)];
        for (ids, why) in [(replaced, Dropped::Replaced), (evicted, Dropped::Evicted)] {
            for tx_id in ids {
                self.remove(&tx_id);
                fx.push(Effect::Drop { tx_id, why });
            }
        }
        let above = self.spaces.get(&tx.ns).is_some_and(|s| s.nonces.range(tx.nonce..).nth(1).is_some());
        if top_changed && above {
            fx.push(Effect::Rejudge { ns: tx.ns, above: tx.nonce });
        }
        fx
    }

    /// Drops the listed held transactions. Where one was its nonce's
    /// highest-ranked version and the namespace holds nonces above it, the
    /// reserves those are judged after changed: one [`Effect::Rejudge`] a
    /// namespace, from its lowest such nonce, after the drops.
    fn inadmissible(&mut self, list: Vec<(B32, Reject)>) -> Vec<Effect> {
        let bad: BTreeMap<B32, Reject> = list.into_iter().collect();
        let top =
            |m: &Mempool, ns: &Namespace, n: u64| m.versions(ns, n).and_then(|nv| nv.held.first()).map(|v| v.tx_id);
        let before: BTreeMap<(Namespace, u64), Option<B32>> = bad
            .keys()
            .filter_map(|id| self.txs.get(id))
            .map(|h| ((h.tx.ns, h.tx.nonce), top(self, &h.tx.ns, h.tx.nonce)))
            .collect();
        let mut fx = self.leave_where(|h, _| bad.get(&h.tx.tx_id).map(|r| Dropped::Inadmissible(*r)));
        let mut lowest: BTreeMap<Namespace, u64> = BTreeMap::new();
        for ((ns, n), was) in before {
            if top(self, &ns, n) != was {
                lowest.entry(ns).or_insert(n);
            }
        }
        for (ns, n) in lowest {
            let above = self.spaces.get(&ns).is_some_and(|s| s.nonces.range((Excluded(n), Unbounded)).next().is_some());
            if above {
                fx.push(Effect::Rejudge { ns, above: n });
            }
        }
        fx
    }

    /// The held transactions to evict, in order, so that `new` fits the
    /// bounds once it is held as `after` with `replaced` gone, its
    /// namespace's next being `next`; None when it cannot fit (the module
    /// doc's eviction). Changes nothing.
    fn room_for(&self, new: &Held, next: u64, after: &NonceVersions, replaced: &[B32]) -> Option<Vec<B32>> {
        let get = |id: &B32| if *id == new.tx.tx_id { Some(new) } else { self.txs.get(id) };
        let gone = || replaced.iter().filter_map(|id| self.txs.get(id));
        let mut count = self.txs.len() + 1 - replaced.len();
        let mut bytes = self.bytes + u64::from(new.tx.bytes) - gone().map(|h| u64::from(h.tx.bytes)).sum::<u64>();
        let mut own = self.own + usize::from(new.own) - gone().filter(|h| h.own).count();
        let over = |count: usize, bytes: u64| count > self.cfg.max_txs || bytes > self.cfg.max_bytes;
        // A unit holding `k` own transactions may go while `own - k` stays
        // at or above the exemption.
        let may = |k: usize, own: usize| k == 0 || own.checked_sub(k).is_some_and(|left| left >= self.cfg.own_exempt);
        // The namespaces the plan changes, starting with the new one's as
        // it would be; eviction looks past the index for these.
        let plan_of = |ns: &Namespace| -> Plan {
            self.spaces.get(ns).map_or_else(Plan::new, |s| {
                s.nonces.iter().map(|(n, nv)| (*n, nv.held.iter().map(|v| v.tx_id).collect())).collect()
            })
        };
        let next_of = |ns: &Namespace| if *ns == new.tx.ns { next } else { self.spaces.get(ns).map_or(0, |s| s.next) };
        let mut plans: BTreeMap<Namespace, Plan> = BTreeMap::new();
        let mut mine = plan_of(&new.tx.ns);
        mine.insert(new.tx.nonce, after.held.iter().map(|v| v.tx_id).collect());
        plans.insert(new.tx.ns, mine);
        let mut out = Vec::new();
        while over(count, bytes) {
            let own_now = own;
            let outside = self.units.iter().find(|u| {
                !plans.contains_key(&u.ns) && may(self.spaces.get(&u.ns).map_or(0, |s| s.top_own(&self.txs)), own_now)
            });
            let inside = plans
                .iter()
                .filter_map(|(ns, p)| unit_of(*ns, next_of(ns), p, get, self.b1, self.b2))
                .filter(|(_, k)| may(*k, own_now))
                .map(|(u, _)| u)
                .min();
            let pick = outside.copied().into_iter().chain(inside).min()?;
            let plan = plans.entry(pick.ns).or_insert_with(|| plan_of(&pick.ns));
            let (top, ids) = plan.pop_last()?;
            if pick.ns == new.tx.ns && top == new.tx.nonce {
                return None;
            }
            for id in ids {
                let h = get(&id)?;
                count -= 1;
                bytes -= u64::from(h.tx.bytes);
                own -= usize::from(h.own);
                out.push(id);
            }
        }
        Some(out)
    }

    /// Puts a namespace's eviction unit in the index afresh.
    fn reindex(&mut self, ns: &Namespace) {
        let Mempool { spaces, txs, units, b1, b2, .. } = self;
        let Some(space) = spaces.get_mut(ns) else { return };
        if let Some(u) = space.unit.take() {
            units.remove(&u);
        }
        let plan: Plan = space.nonces.iter().map(|(n, nv)| (*n, nv.held.iter().map(|v| v.tx_id).collect())).collect();
        space.unit = unit_of(*ns, space.next, &plan, |id| txs.get(id), *b1, *b2).map(|(u, _)| u);
        units.extend(space.unit);
    }

    fn head(&mut self, h: Head) -> Vec<Effect> {
        self.b1 = h.b1;
        self.b2 = h.b2;
        self.rules = h.rules;
        let nexts: BTreeMap<Namespace, u64> = h.nexts.into_iter().collect();
        let mut fx = Vec::new();
        for (ns, space) in &mut self.spaces {
            match nexts.get(ns) {
                Some(n) => space.next = *n,
                None => fx.push(Effect::Illegal(Illegal::NextMissing { ns: *ns })),
            }
        }
        let bad: BTreeMap<B32, Reject> = h.inadmissible.into_iter().collect();
        let (window, slot_ms) = (u64::from(self.rules.nonce_window), h.slot_ms);
        fx.extend(self.leave_where(|held, next| {
            let t = &held.tx;
            match leaves(t.nonce, t.expires_at, next, slot_ms, !bad.contains_key(&t.tx_id)) {
                Some(Leaves::NextPassed) => Some(Dropped::NextPassed),
                Some(Leaves::Expired) => Some(Dropped::Expired),
                Some(Leaves::Inadmissible) => bad.get(&t.tx_id).map(|r| Dropped::Inadmissible(*r)),
                None => window_check(t.nonce, next, window).is_err().then_some(Dropped::OutsideWindow),
            }
        }));
        // The base fees move every rank.
        let held: Vec<Namespace> = self.spaces.keys().copied().collect();
        for ns in &held {
            self.reindex(ns);
        }
        fx
    }

    /// Drops every held transaction `why` names a reason for, given its
    /// namespace's next, in txId order.
    fn leave_where(&mut self, why: impl Fn(&Held, u64) -> Option<Dropped>) -> Vec<Effect> {
        let gone: Vec<(B32, Dropped)> = self
            .txs
            .values()
            .filter_map(|h| {
                let next = self.spaces.get(&h.tx.ns).map_or(0, |s| s.next);
                why(h, next).map(|w| (h.tx.tx_id, w))
            })
            .collect();
        gone.into_iter()
            .map(|(tx_id, why)| {
                self.remove(&tx_id);
                Effect::Drop { tx_id, why }
            })
            .collect()
    }

    /// The transactions for a block at the slot starting at `slot_ms`,
    /// asked for at `now_ms`, within `budget`, in order (the module doc's
    /// selection).
    pub fn select(&self, now_ms: u64, slot_ms: u64, budget: Budget) -> Vec<B32> {
        let mut heap: BinaryHeap<(Rank, Namespace, u64)> = BinaryHeap::new();
        for (ns, space) in &self.spaces {
            if let Some(h) = self.ready(space, space.next, now_ms, slot_ms) {
                heap.push((h.rank(self.b1, self.b2), *ns, space.next));
            }
        }
        let mut used = Budget::default();
        let mut out = Vec::new();
        while let Some((rank, ns, nonce)) = heap.pop() {
            let Some(h) = self.txs.get(&rank.id.0) else { continue };
            let next =
                used.add(&h.tx).filter(|n| n.items <= budget.items && n.bytes <= budget.bytes && n.ru <= budget.ru);
            let Some(next) = next else {
                // Passed over: its namespace's higher nonces need it first.
                continue;
            };
            used = next;
            out.push(h.tx.tx_id);
            if let (Some(n), Some(space)) = (nonce.checked_add(1), self.spaces.get(&ns)) {
                if let Some(h) = self.ready(space, n, now_ms, slot_ms) {
                    heap.push((h.rank(self.b1, self.b2), ns, n));
                }
            }
        }
        self.proposals_first(out)
    }

    /// Private groups (P61, 6.5): a proposer includes a group's proposals
    /// of an epoch in index order, then its commit. Each commit selected
    /// before a proposal of its group moves to just after the group's last
    /// selected proposal; nothing else moves, and the set is the same.
    fn proposals_first(&self, out: Vec<B32>) -> Vec<B32> {
        let ns_of = |id: &B32| self.txs.get(id).map(|h| h.tx.ns);
        let mut last: BTreeMap<B32, usize> = BTreeMap::new();
        for (i, id) in out.iter().enumerate() {
            if let Some(ns) = ns_of(id).filter(key_epoch::is_proposals) {
                last.insert(ns.principal, i);
            }
        }
        if last.is_empty() {
            return out;
        }
        let mut waiting: BTreeMap<B32, Vec<B32>> = BTreeMap::new();
        let mut res = Vec::with_capacity(out.len());
        for (i, id) in out.iter().enumerate() {
            let ns = ns_of(id);
            if let Some(ns) = ns.filter(key_epoch::is_commits) {
                if last.get(&ns.principal).is_some_and(|&j| j > i) {
                    waiting.entry(ns.principal).or_default().push(*id);
                    continue;
                }
            }
            res.push(*id);
            if let Some(ns) = ns.filter(key_epoch::is_proposals) {
                if last.get(&ns.principal) == Some(&i) {
                    res.extend(waiting.remove(&ns.principal).unwrap_or_default());
                }
            }
        }
        res
    }

    /// The version of `nonce` a block may take now: the one held version,
    /// once its hold and wait have passed, before it expires at the slot,
    /// and while its `maxFee` covers `worst`. None for a gap, a contested
    /// nonce or one still held back.
    fn ready(&self, space: &Space, nonce: u64, now_ms: u64, slot_ms: u64) -> Option<&Held> {
        let [v] = space.nonces.get(&nonce)?.held.as_slice() else { return None };
        let h = self.txs.get(&v.tx_id)?;
        let eligible = self.eligible(h)?;
        (eligible <= now_ms && slot_ms < h.tx.expires_at && h.tx.covered(self.b1, self.b2)).then_some(h)
    }

    /// Its hold start plus `holdMs` plus its wait; None with no start.
    fn eligible(&self, h: &Held) -> Option<u64> {
        h.since_ms.map(|s| s.saturating_add(u64::from(h.wait_ms)).saturating_add(u64::from(self.rules.hold_ms)))
    }

    /// When a held transaction may first be proposed: its hold start plus
    /// `holdMs` plus its wait. None while it is not held or has no start.
    pub fn eligible_at(&self, tx_id: &B32) -> Option<u64> {
        self.eligible(self.txs.get(tx_id)?)
    }

    /// Removes a held transaction. When the last version of its nonce goes,
    /// the nonce's count starts again; when its namespace's last goes, the
    /// namespace goes too.
    fn remove(&mut self, tx_id: &B32) -> Option<Held> {
        let h = self.txs.remove(tx_id)?;
        self.bytes -= u64::from(h.tx.bytes);
        self.own -= usize::from(h.own);
        if let Some(space) = self.spaces.get_mut(&h.tx.ns) {
            if let Some(nv) = space.nonces.get(&h.tx.nonce) {
                let left = nv.leave(tx_id);
                if left.held.is_empty() {
                    space.nonces.remove(&h.tx.nonce);
                } else {
                    space.nonces.insert(h.tx.nonce, left);
                }
            }
        }
        self.reindex(&h.tx.ns);
        if self.spaces.get(&h.tx.ns).is_some_and(|s| s.nonces.is_empty()) {
            self.spaces.remove(&h.tx.ns);
        }
        Some(h)
    }

    /// The validator's settings.
    pub fn cfg(&self) -> Cfg {
        self.cfg
    }

    /// The rule values in force.
    pub fn rules(&self) -> Rules {
        self.rules
    }

    /// The bytes base fee of the latest head.
    pub fn b1(&self) -> u128 {
        self.b1
    }

    /// The RU base fee of the latest head, which the version rule reads.
    pub fn b2(&self) -> u128 {
        self.b2
    }

    /// The number of held transactions.
    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// The held transactions' bytes.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// The holder's own transactions held.
    pub fn own(&self) -> usize {
        self.own
    }

    /// A held transaction.
    pub fn get(&self, tx_id: &B32) -> Option<&Held> {
        self.txs.get(tx_id)
    }

    /// Every held transaction, by txId.
    pub fn held(&self) -> impl Iterator<Item = &Held> {
        self.txs.values()
    }

    /// The namespaces the mempool holds, whose next nonces a head gives.
    pub fn namespaces(&self) -> impl Iterator<Item = &Namespace> {
        self.spaces.keys()
    }

    /// A held namespace's next nonce.
    pub fn next(&self, ns: &Namespace) -> Option<u64> {
        self.spaces.get(ns).map(|s| s.next)
    }

    /// The versions held of one nonce, in rank order, and the count
    /// accepted since none was held.
    pub fn versions(&self, ns: &Namespace, nonce: u64) -> Option<&NonceVersions> {
        self.spaces.get(ns)?.nonces.get(&nonce)
    }

    /// The top transaction at each held nonce in `from..below`, in nonce order.
    pub(crate) fn top_ids(&self, ns: &Namespace, from: u64, below: u64) -> Vec<B32> {
        // A new head can move the next nonce past a transaction still being judged.
        if from >= below {
            return Vec::new();
        }
        let Some(space) = self.spaces.get(ns) else { return Vec::new() };
        space.nonces.range(from..below).filter_map(|(_, versions)| versions.held.first().map(|v| v.tx_id)).collect()
    }

    /// Checks that the state is whole:
    /// - every held transaction is held by its nonce, and the reverse;
    /// - no nonce or namespace is empty, and each namespace keeps its
    ///   entry window;
    /// - the byte and own counts are the sums;
    /// - the bounds hold;
    /// - the eviction index holds each namespace's unit as it is now.
    pub fn check(&self) -> Result<(), String> {
        let mut seen = 0usize;
        let mut units = BTreeSet::new();
        for (ns, space) in &self.spaces {
            if space.nonces.is_empty() {
                return Err(format!("{ns:?}: an empty namespace"));
            }
            let plan: Plan =
                space.nonces.iter().map(|(n, nv)| (*n, nv.held.iter().map(|v| v.tx_id).collect())).collect();
            let unit = unit_of(*ns, space.next, &plan, |id| self.txs.get(id), self.b1, self.b2).map(|(u, _)| u);
            if unit.is_none() || unit != space.unit {
                return Err(format!("{ns:?}: its eviction unit is stale"));
            }
            units.extend(unit);
            for (nonce, nv) in &space.nonces {
                if nv.held.is_empty() {
                    return Err(format!("{ns:?} {nonce}: an empty nonce"));
                }
                if window_check(*nonce, space.next, u64::from(self.rules.nonce_window)).is_err() {
                    return Err(format!("{ns:?} {nonce}: outside the window from {}", space.next));
                }
                for v in &nv.held {
                    match self.txs.get(&v.tx_id) {
                        Some(h) if h.tx.ns == *ns && h.tx.nonce == *nonce && h.tx.version() == *v => seen += 1,
                        _ => return Err(format!("{ns:?} {nonce}: a version not held as itself")),
                    }
                }
            }
        }
        if seen != self.txs.len() {
            return Err(format!("{} held, {seen} by their nonces", self.txs.len()));
        }
        let sum: u64 = self.txs.values().map(|h| u64::from(h.tx.bytes)).sum();
        if sum != self.bytes {
            return Err(format!("bytes {} but the sum is {sum}", self.bytes));
        }
        if self.txs.values().filter(|h| h.own).count() != self.own {
            return Err("the own count is stale".to_string());
        }
        if self.txs.len() > self.cfg.max_txs || self.bytes > self.cfg.max_bytes {
            return Err(format!("{} transactions and {} bytes, past the bounds", self.txs.len(), self.bytes));
        }
        if units != self.units {
            return Err("the eviction index is stale".to_string());
        }
        Ok(())
    }
}

impl Space {
    /// The holder's own versions of the highest held nonce.
    fn top_own(&self, txs: &BTreeMap<B32, Held>) -> usize {
        self.nonces
            .last_key_value()
            .map_or(0, |(_, nv)| nv.held.iter().filter(|v| txs.get(&v.tx_id).is_some_and(|h| h.own)).count())
    }
}
