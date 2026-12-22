//! The chain's gossip limits, apart from the daily ones and from each other
//! (one per topic), so chain traffic draws on no daily budget, and a peer's
//! chain traffic counts against nothing of its daily standing.
//!
//! Each topic's limits are built as the daily ones are: per budget key (a
//! peer, or a public address) a token bucket of messages with a slow start
//! until the peer is proven (16 of its messages accepted on that topic),
//! taken before the gate hashes a message, so a message over it costs
//! nothing more; and on [`GossipLimiter`], across all peers a rate of new
//! messages and of new bytes and an unproven peers' share, with fair shares
//! per key under contention, and the messages waiting for a verdict. The
//! peer's ignore load and late rejects there are the chain's alone. A
//! devnet's chain-champion-keys proves no one: its messages are accepted
//! before the signing service checks them, so its limits are the same for
//! every peer, and an Ignore verdict there, the engine's or the host's
//! precheck's, costs no ignore load ([`ChainLimiter::ignored_verdict`]).
//!
//! On top of that, the window of messages waiting for the engine's verdict
//! ([`PendingLimits`]) is shared out: each budget key may hold only a few
//! while it is unproven, unproven keys together only part of the window,
//! and peers this host did not dial only part of it, so the rest stays for
//! the peers it chose. A slow engine then can't be used to fill the window
//! with a few fresh identities' messages and keep an honest block out.

use std::collections::HashMap;
use std::time::Instant;

use libp2p::PeerId;

use super::{ChainConfig, ChainTopic, PendingLimits, TopicLimits};
use crate::limits::{Bucket, BudgetKey, GlobalGossipLimits, GossipLimiter, GossipRefusal};
use crate::provisional;

/// A chain message's charge on the pending window: release it with
/// [`ChainLimiter::release`] once its verdict is in or its time is up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Charge {
    pub(crate) peer: PeerId,
    pub(crate) key: BudgetKey,
    pub(crate) topic: ChainTopic,
    pub(crate) bytes: usize,
    /// Counted in the unproven keys' part of the window.
    unproven: bool,
    /// Counted in the part of peers this host did not dial.
    inbound: bool,
}

/// The per-key rate [`GossipLimiter`] is given: never reached, since the
/// chain's own per-key rate is taken first ([`ChainLimiter::take_rate`]).
const UNLIMITED: u32 = 1 << 30;

/// One topic's limits.
#[derive(Debug)]
struct TopicLimiter {
    limits: TopicLimits,
    window: PendingLimits,
    /// The rate of messages per budget key, copies included.
    rates: HashMap<BudgetKey, Bucket>,
    inner: GossipLimiter,
    /// Messages waiting and their bytes, per budget key.
    keys: HashMap<BudgetKey, (usize, usize)>,
    /// Messages of unproven keys waiting.
    unproven: usize,
    /// Messages of peers this host did not dial waiting.
    inbound: usize,
}

impl TopicLimiter {
    /// The burst of `peer`'s rate: the slow start's until it is proven.
    fn rate_burst(&self, peer: &PeerId) -> f64 {
        let l = self.limits;
        f64::from(if self.inner.is_proven(peer) { l.burst } else { l.slow_start_burst.min(l.burst) })
    }
}

/// The chain's gossip limits: one [`TopicLimiter`] per topic.
#[derive(Debug)]
pub(crate) struct ChainLimiter {
    topics: [TopicLimiter; ChainTopic::COUNT],
}

impl ChainLimiter {
    /// The chain's limits, each topic's remembering the state of at most
    /// `max_peers` peers and as many budget keys
    /// ([`crate::HostConfig::limiter_peers`]).
    pub(crate) fn new(cfg: &ChainConfig, max_peers: usize) -> Self {
        Self {
            topics: ChainTopic::ALL.map(|t| {
                let l = *cfg.limits(t);
                let inner =
                    GossipLimiter::new(UNLIMITED, UNLIMITED, l.pending.per_key, provisional::SCORE_IGNORE_FLOOD_DECAY)
                        .with_slow_start(UNLIMITED, provisional::PROVEN_AFTER_ACCEPTED)
                        .with_global(GlobalGossipLimits {
                            new_per_sec: l.new_per_sec,
                            new_burst: l.new_burst,
                            unproven_per_sec: l.unproven_per_sec,
                            unproven_burst: l.unproven_burst,
                            bytes_per_sec: l.bytes_per_sec,
                            byte_burst: l.byte_burst,
                            max_pending: l.pending.total,
                            max_pending_bytes: l.pending.total_bytes,
                        })
                        .with_max_peers(max_peers);
                TopicLimiter {
                    limits: l,
                    window: l.pending,
                    rates: HashMap::new(),
                    inner,
                    keys: HashMap::new(),
                    unproven: 0,
                    inbound: 0,
                }
            }),
        }
    }

    /// `peer` connected (its first connection), reached through `key`: at
    /// each topic's bound its state goes only after that of every peer not
    /// connected, so a connected flooder keeps its penalty, its ignore load
    /// and its proof however many short-lived identities pass.
    pub(crate) fn connected(&mut self, peer: PeerId, key: BudgetKey) {
        for t in &mut self.topics {
            t.inner.connected(peer, key);
        }
    }

    /// `peer`'s last connection closed: its state is kept as before, and
    /// goes first at the bound.
    pub(crate) fn disconnected(&mut self, peer: &PeerId) {
        for t in &mut self.topics {
            t.inner.disconnected(peer);
        }
    }

    fn topic(&mut self, t: ChainTopic) -> &mut TopicLimiter {
        &mut self.topics[t.index()]
    }

    /// Take one token of the rate of `key`, through which `peer` sends a
    /// message on `topic`, copies included: its burst is the slow start's
    /// until `peer` is proven on the topic. Over it:
    /// [`GossipRefusal::Rate`], the peer's doing. The gate takes it before
    /// it hashes the message.
    pub(crate) fn take_rate(
        &mut self,
        peer: &PeerId,
        key: BudgetKey,
        topic: ChainTopic,
        now: Instant,
    ) -> Result<(), GossipRefusal> {
        let t = self.topic(topic);
        let l = t.limits;
        let burst = t.rate_burst(peer);
        let bucket = t.rates.entry(key).or_insert_with(|| Bucket::full(burst, now));
        if bucket.take(f64::from(l.per_sec), burst, 1.0, now) {
            Ok(())
        } else {
            Err(GossipRefusal::Rate)
        }
    }

    /// Give back the token of `key`'s rate on `topic` that a copy from
    /// `peer` took: a copy of a message counted against `peer`, which the
    /// gate judges afresh with no rate token taken. Only right after
    /// [`ChainLimiter::take_rate`] for that copy: on its own, it adds a
    /// token, up to the burst.
    pub(crate) fn give_back_rate(&mut self, peer: &PeerId, key: BudgetKey, topic: ChainTopic) {
        let t = self.topic(topic);
        let burst = t.rate_burst(peer);
        if let Some(bucket) = t.rates.get_mut(&key) {
            bucket.give(burst, 1.0);
        }
    }

    /// Let one new message (one gossipsub does not hold) of `peer` on
    /// `topic`, reached through `key`, of `bytes` bytes, in at `now`, its
    /// rate token taken, or refuse it. `dialed`: this host dialed `peer`. It
    /// waits for a verdict: it is charged to the window, and its charge
    /// returned. Refusals as on the daily path: every one but
    /// [`GossipRefusal::Saturated`] is the peer's doing.
    pub(crate) fn admit(
        &mut self,
        peer: PeerId,
        key: BudgetKey,
        topic: ChainTopic,
        bytes: usize,
        dialed: bool,
        now: Instant,
    ) -> Result<Charge, GossipRefusal> {
        // An attestation's window follows the peer's proof on any chain
        // topic: attestations come once a day and a node starts afresh with
        // each release, so at a round's start a relay that carried blocks
        // all day is seldom proven on chain-tdh-attest itself, and the
        // round's burst through it must fit.
        let proven_elsewhere = topic.is_attest() && self.is_proven(&peer);
        let t = self.topic(topic);
        let w = t.window;
        let unproven = !t.inner.is_proven(&peer) && !proven_elsewhere;
        let (n, b) = t.keys.get(&key).copied().unwrap_or_default();
        let per_key = if unproven { w.per_unproven_key } else { w.per_key };
        if n >= per_key || b + bytes > w.per_key_bytes {
            return Err(GossipRefusal::Pending);
        }
        // A full part of the window is the host's doing, as a full window
        // is: the peer that finds it full is not the one that filled it.
        if (unproven && t.unproven >= w.unproven) || (!dialed && t.inbound >= w.inbound) {
            return Err(GossipRefusal::Saturated);
        }
        t.inner.admit(peer, key, bytes, true, now)?;
        t.keys.insert(key, (n + 1, b + bytes));
        t.unproven += usize::from(unproven);
        t.inbound += usize::from(!dialed);
        Ok(Charge { peer, key, topic, bytes, unproven, inbound: !dialed })
    }

    /// A message charged with `c` no longer waits.
    pub(crate) fn release(&mut self, c: Charge) {
        let t = self.topic(c.topic);
        t.inner.validated(&c.peer, c.bytes);
        if let Some((n, b)) = t.keys.get_mut(&c.key) {
            *n = n.saturating_sub(1);
            *b = b.saturating_sub(c.bytes);
            if *n == 0 {
                t.keys.remove(&c.key);
            }
        }
        t.unproven = t.unproven.saturating_sub(usize::from(c.unproven));
        t.inbound = t.inbound.saturating_sub(usize::from(c.inbound));
    }

    /// One control action of a peer reached through `key`, carrying `ids`
    /// message IDs: within the key's control budget, as on the daily path.
    pub(crate) fn admit_control(&mut self, key: BudgetKey, ids: usize, now: Instant) -> Result<(), GossipRefusal> {
        self.topic(ChainTopic::Block).inner.admit_control(key, ids, now)
    }

    /// A message of `peer` on `topic` was accepted: a step towards being
    /// proven on that topic. It proves nothing on the daily topics, and a
    /// devnet's chain-champion-keys message proves nothing at all: the node
    /// accepts those before its signing service checks them, so junk of the
    /// right kind is accepted too, and would buy a fresh peer the wider
    /// attestation window and ignore threshold of a proven one.
    pub(crate) fn accepted(&mut self, peer: PeerId, topic: ChainTopic, now: Instant) {
        if topic == ChainTopic::ChampionKeys {
            return;
        }
        self.topic(topic).inner.accepted(peer, now);
    }

    /// Whether `peer` is proven on any topic: never on chain-champion-keys,
    /// where no accept counts ([`ChainLimiter::accepted`]).
    pub(crate) fn is_proven(&self, peer: &PeerId) -> bool {
        self.topics.iter().any(|t| t.inner.is_proven(peer))
    }

    /// Count one ignored (or refused, or expired) message of `peer` on
    /// `topic`, in the chain's own ignore load.
    pub(crate) fn ignored(&mut self, peer: PeerId, topic: ChainTopic, now: Instant) {
        self.topic(topic).inner.ignored(peer, now);
    }

    /// The verdict on a message of `peer` on `topic` was Ignore, the
    /// engine's or the host's precheck's: counted as
    /// [`ChainLimiter::ignored`], but on a devnet's chain-champion-keys,
    /// where it costs `peer` nothing. The node's gate Ignores a message it
    /// can't place yet, and one an honest relay forwarded under the other
    /// of a holder's two records; the precheck Ignores a first byte the
    /// host doesn't know, which may be a kind a later version sends
    /// ([`super::precheck`]). A flood there is held by the topic's rate
    /// ([`ChainLimiter::take_rate`]), taken before any check, and each one
    /// over it is still charged.
    pub(crate) fn ignored_verdict(&mut self, peer: PeerId, topic: ChainTopic, now: Instant) {
        if topic == ChainTopic::ChampionKeys {
            return;
        }
        self.ignored(peer, topic, now);
    }

    /// Count one late reject of `peer` on `topic`.
    pub(crate) fn late_rejected(&mut self, peer: PeerId, topic: ChainTopic, now: Instant) {
        self.topic(topic).inner.late_rejected(peer, now);
    }

    /// `peer`'s chain ignore load and late rejects, every topic together.
    pub(crate) fn loads(&mut self, peer: &PeerId, now: Instant) -> (f64, f64) {
        self.topics
            .iter_mut()
            .fold((0.0, 0.0), |(i, l), t| (i + t.inner.ignore_load(peer, now), l + t.inner.late_rejects(peer, now)))
    }

    /// Whether every topic's limits were told `peer` is connected (tests).
    #[cfg(test)]
    pub(crate) fn is_connected(&self, peer: &PeerId) -> bool {
        self.topics.iter().all(|t| t.inner.is_connected(peer))
    }

    /// The most peers each topic's limits remember (tests).
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.topics[0].inner.max_peers()
    }

    /// Messages of `topic` waiting, and their bytes.
    #[cfg(test)]
    pub(crate) fn pending(&self, topic: ChainTopic) -> (usize, usize) {
        self.topics[topic.index()].inner.pending()
    }

    /// Drop state that is the same as a new peer's or key's: full rate
    /// buckets among them.
    pub(crate) fn prune(&mut self, now: Instant) {
        for t in &mut self.topics {
            t.inner.prune(now);
            let l = t.limits;
            t.rates.retain(|_, b| !b.is_full_at(f64::from(l.per_sec), f64::from(l.burst), now));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::chain::ChainTag;

    fn small() -> ChainConfig {
        let mut c = ChainConfig::new(ChainTag([0; 8]), crate::chain::ChainBudget::home_onion());
        c.block.pending = PendingLimits {
            per_key: 3,
            per_key_bytes: 300,
            per_unproven_key: 2,
            unproven: 4,
            inbound: 5,
            total: 6,
            total_bytes: 1000,
        };
        c.tx.pending = PendingLimits {
            per_key: 1,
            per_key_bytes: 100,
            per_unproven_key: 1,
            unproven: 1,
            inbound: 1,
            total: 1,
            total_bytes: 100,
        };
        c.block.per_sec = 1;
        c.block.burst = 10;
        c
    }

    fn peers(n: usize) -> Vec<PeerId> {
        (0..n).map(|_| PeerId::random()).collect()
    }

    /// At a rack's size the chain's limits keep a connected flooder's
    /// penalty, its ignore load and its proof past 16,384 other connected
    /// peers; with the old 4,096 they go. And told who is connected, it
    /// keeps them while 25,000 short-lived identities pass; not told, the
    /// least recently used first, they go.
    #[test]
    fn a_racks_chain_limits_keep_a_connected_flooders_state() {
        let rack = crate::HostConfig::rack(crate::Keypair::generate_ed25519(), vec![]);
        let t0 = Instant::now();
        // A flooder, proven on chain-tx, its lists ignored and a late
        // reject charged; then `others` more peers whose lists are ignored.
        let run = |max_peers: usize, others: usize, short_lived: bool, told: bool| {
            let mut l = ChainLimiter::new(&small(), max_peers);
            let f = PeerId::random();
            if told {
                l.connected(f, BudgetKey::Peer(f));
            }
            prove(&mut l, f, ChainTopic::Tx, t0);
            for _ in 0..20 {
                l.ignored(f, ChainTopic::Tx, t0);
            }
            l.late_rejected(f, ChainTopic::Tx, t0);
            let mut now = t0;
            for _ in 0..others {
                now += Duration::from_micros(1);
                let q = PeerId::random();
                if told {
                    l.connected(q, BudgetKey::Peer(q));
                }
                // Twice: a state worth keeping, which a prune leaves.
                l.ignored(q, ChainTopic::Tx, now);
                l.ignored(q, ChainTopic::Tx, now);
                if told && short_lived {
                    l.disconnected(&q);
                }
            }
            let (ignore, late) = l.loads(&f, now);
            (l.is_proven(&f), ignore > 10.0, late > 0.5)
        };
        let n = provisional::RACK_MAX_INBOUND_CONNECTIONS as usize;
        assert_eq!(run(rack.limiter_peers(), n, false, true), (true, true, true), "kept past 16,384 connected");
        assert_ne!(run(provisional::MAX_LIMITER_PEERS, n, false, true), (true, true, true), "the old 4,096 kept it");
        assert_eq!(run(rack.limiter_peers(), 25_000, true, true), (true, true, true), "kept through the churn");
        assert_ne!(run(rack.limiter_peers(), 25_000, true, false), (true, true, true), "not told, it was kept");
    }

    /// Prove `p` on `topic`: 16 accepted messages.
    fn prove(l: &mut ChainLimiter, p: PeerId, topic: ChainTopic, t: Instant) {
        for _ in 0..provisional::PROVEN_AFTER_ACCEPTED {
            l.accepted(p, topic, t);
        }
    }

    /// The window, per key: an unproven key holds 2, a proven one 3, and
    /// bytes bind too; over them the peer is refused and charged
    /// ([`GossipRefusal::Pending`]).
    #[test]
    fn a_key_holds_a_few_messages_and_more_once_proven() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let t = Instant::now();
        let [a, b] = peers(2)[..] else { unreachable!() };
        let key = BudgetKey::Peer;
        let block = ChainTopic::Block;
        let first = l.admit(a, key(a), block, 10, true, t).unwrap();
        l.admit(a, key(a), block, 10, true, t).unwrap();
        assert_eq!(l.admit(a, key(a), block, 10, true, t), Err(GossipRefusal::Pending));
        prove(&mut l, a, block, t);
        l.admit(a, key(a), block, 10, true, t).unwrap();
        assert_eq!(l.admit(a, key(a), block, 10, true, t), Err(GossipRefusal::Pending));
        l.release(first);
        assert!(l.admit(a, key(a), block, 10, true, t).is_ok());
        // Bytes: b may hold 300.
        prove(&mut l, b, block, t);
        l.admit(b, key(b), block, 250, true, t).unwrap();
        assert_eq!(l.admit(b, key(b), block, 51, true, t), Err(GossipRefusal::Pending));
    }

    /// Two identities on one public address share their key's part of the
    /// window.
    #[test]
    fn the_window_is_counted_per_budget_key() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let t = Instant::now();
        let [a, b] = peers(2)[..] else { unreachable!() };
        let ip = BudgetKey::Ip("203.0.113.7".parse().unwrap());
        l.admit(a, ip, ChainTopic::Block, 10, true, t).unwrap();
        l.admit(b, ip, ChainTopic::Block, 10, true, t).unwrap();
        assert_eq!(l.admit(b, ip, ChainTopic::Block, 10, true, t), Err(GossipRefusal::Pending));
    }

    /// Unproven keys together hold part of the window, and peers this host
    /// did not dial part of it: the rest stays for proven and chosen peers.
    /// A refusal there is the host's doing ([`GossipRefusal::Saturated`]),
    /// charged to no one.
    #[test]
    fn unproven_and_inbound_peers_hold_only_part_of_the_window() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let t = Instant::now();
        let ps = peers(5);
        let key = BudgetKey::Peer;
        let block = ChainTopic::Block;
        // Unproven, dialed: 4 in all.
        for p in &ps[..2] {
            for _ in 0..2 {
                l.admit(*p, key(*p), block, 10, true, t).unwrap();
            }
        }
        assert_eq!(l.admit(ps[2], key(ps[2]), block, 10, true, t), Err(GossipRefusal::Saturated));
        // Proven, inbound: 5 inbound in all, of which 4 unproven ones are
        // dialed, so 5 more fit... until the topic's total of 6.
        prove(&mut l, ps[3], block, t);
        l.admit(ps[3], key(ps[3]), block, 10, false, t).unwrap();
        prove(&mut l, ps[4], block, t);
        l.admit(ps[4], key(ps[4]), block, 10, false, t).unwrap();
        assert_eq!(l.pending(block), (6, 60));
        assert_eq!(l.admit(ps[4], key(ps[4]), block, 10, true, t), Err(GossipRefusal::Saturated));
        // Transaction lists have a window of their own.
        assert!(l.admit(ps[0], key(ps[0]), ChainTopic::Tx, 10, true, t).is_ok());
        // The inbound part: a fresh limiter, proven peers that dialed in.
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let ps = peers(6);
        for p in &ps {
            prove(&mut l, *p, block, t);
        }
        for p in &ps[..5] {
            l.admit(*p, key(*p), block, 10, false, t).unwrap();
        }
        assert_eq!(l.admit(ps[5], key(ps[5]), block, 10, false, t), Err(GossipRefusal::Saturated));
        assert!(l.admit(ps[5], key(ps[5]), block, 10, true, t).is_ok(), "a dialed peer fits");
    }

    /// The rate counts every message, copies included, per key and topic,
    /// with a slow start until the peer is proven; full buckets are pruned.
    #[test]
    fn the_rate_counts_copies_with_a_slow_start() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let a = PeerId::random();
        let key = BudgetKey::Peer(a);
        let t = Instant::now();
        // Unproven: the slow start's burst (16), here above the burst of 10.
        for _ in 0..10 {
            l.take_rate(&a, key, ChainTopic::Block, t).unwrap();
        }
        assert_eq!(l.take_rate(&a, key, ChainTopic::Block, t), Err(GossipRefusal::Rate));
        let later = t + Duration::from_secs(1);
        l.take_rate(&a, key, ChainTopic::Block, later).unwrap();
        assert_eq!(l.take_rate(&a, key, ChainTopic::Block, later), Err(GossipRefusal::Rate));
        // The other topic has its own bucket: an unproven peer there starts
        // at its slow start (128 lists).
        for _ in 0..128 {
            l.take_rate(&a, key, ChainTopic::Tx, t).unwrap();
        }
        assert_eq!(l.take_rate(&a, key, ChainTopic::Tx, t), Err(GossipRefusal::Rate));
        // Proven, a fresh key gets the full burst.
        let b = PeerId::random();
        prove(&mut l, b, ChainTopic::Tx, t);
        for _ in 0..1024 {
            l.take_rate(&b, BudgetKey::Peer(b), ChainTopic::Tx, t).unwrap();
        }
        assert_eq!(l.take_rate(&b, BudgetKey::Peer(b), ChainTopic::Tx, t), Err(GossipRefusal::Rate));
        l.prune(t + Duration::from_secs(3600));
        assert!(l.topics.iter().all(|t| t.rates.is_empty()));
    }

    /// The chain's ignore load and late rejects are its own: nothing on
    /// the daily limiter moves, and accepts prove only on their topic.
    #[test]
    fn loads_and_proof_are_the_chains_own() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let a = PeerId::random();
        let t = Instant::now();
        l.ignored(a, ChainTopic::Tx, t);
        l.ignored(a, ChainTopic::Block, t);
        l.late_rejected(a, ChainTopic::Tx, t);
        let (ignore, late) = l.loads(&a, t);
        assert!((ignore - 2.0).abs() < 1e-9 && (late - 1.0).abs() < 1e-9);
        assert!(!l.is_proven(&a));
        prove(&mut l, a, ChainTopic::Tx, t);
        assert!(l.is_proven(&a));
        assert!(!l.topics[ChainTopic::Block.index()].inner.is_proven(&a));
    }

    /// A devnet's chain-champion-keys proves no one, however many of a
    /// peer's messages are accepted there: its attestation window stays an
    /// unproven peer's (32 waiting, the 33rd refused).
    #[test]
    fn champion_accepts_prove_nothing() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let (a, t) = (PeerId::random(), Instant::now());
        for _ in 0..1_000 {
            l.accepted(a, ChainTopic::ChampionKeys, t);
        }
        assert!(!l.is_proven(&a));
        let (key, attest) = (BudgetKey::Peer(a), ChainTopic::TdhAttest);
        for _ in 0..32 {
            l.admit(a, key, attest, 211, true, t).unwrap();
        }
        assert_eq!(l.admit(a, key, attest, 211, true, t), Err(GossipRefusal::Pending));
    }

    /// The engine's Ignore of a devnet's chain-champion-keys message costs
    /// its relay nothing, however many: its ignore load stays 0, and so
    /// does its score's ignore term at a threshold of 0.
    #[test]
    fn a_champion_ignore_charges_its_relay_nothing() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let (a, t) = (PeerId::random(), Instant::now());
        for _ in 0..10_000 {
            l.ignored_verdict(a, ChainTopic::ChampionKeys, t);
        }
        let (ignore, late) = l.loads(&a, t);
        assert!(ignore.abs() < 1e-12 && late.abs() < 1e-12, "{ignore} {late}");
        assert!(crate::scoring::ignore_flood_score(ignore, 0.0).abs() < 1e-12);
    }

    /// On every other chain topic the engine's Ignore still charges its
    /// relay one unit of ignore load.
    #[test]
    fn every_other_topics_ignore_still_charges() {
        let t = Instant::now();
        for topic in ChainTopic::ALL.into_iter().filter(|t| *t != ChainTopic::ChampionKeys) {
            let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
            let a = PeerId::random();
            for _ in 0..20 {
                l.ignored_verdict(a, topic, t);
            }
            let (ignore, _) = l.loads(&a, t);
            assert!((ignore - 20.0).abs() < 1e-9, "{}: {ignore}", topic.index());
        }
    }

    /// A free Ignore buys a flood nothing: chain-champion-keys's rate, taken
    /// per budget key before the gate hashes a message, holds a peer whose
    /// every message is Ignored to 1,536 at once and 72 a second after, and
    /// each one over it is refused as the peer's doing.
    #[test]
    fn a_champion_flood_is_held_to_the_topics_rate() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let (a, t) = (PeerId::random(), Instant::now());
        let (key, champion) = (BudgetKey::Peer(a), ChainTopic::ChampionKeys);
        let mut taken = 0;
        for _ in 0..2_000 {
            if l.take_rate(&a, key, champion, t).is_ok() {
                taken += 1;
                l.ignored_verdict(a, champion, t);
            }
        }
        assert_eq!(taken, 1_536);
        assert!(l.take_rate(&a, key, champion, t).is_err_and(|r| r.is_peers_doing()));
        let later = t + Duration::from_secs(1);
        let mut more = 0;
        while l.take_rate(&a, key, champion, later).is_ok() {
            more += 1;
        }
        assert_eq!(more, 72);
    }

    /// Chain-tdh-attest has a rate and a window of its own: a peer that
    /// spent its list rate and fills the lists' window still sends
    /// attestations up to their slow start (256), and a whole roster's
    /// (16,384) once proven there.
    #[test]
    fn attestations_have_a_rate_and_a_window_of_their_own() {
        let mut l = ChainLimiter::new(&small(), provisional::MAX_LIMITER_PEERS);
        let (a, t) = (PeerId::random(), Instant::now());
        let key = BudgetKey::Peer(a);
        while l.take_rate(&a, key, ChainTopic::Tx, t).is_ok() {}
        l.admit(a, key, ChainTopic::Tx, 10, true, t).unwrap();
        assert_eq!(l.admit(a, key, ChainTopic::Tx, 10, true, t), Err(GossipRefusal::Pending));
        let attest = ChainTopic::TdhAttest;
        for _ in 0..256 {
            l.take_rate(&a, key, attest, t).unwrap();
        }
        assert_eq!(l.take_rate(&a, key, attest, t), Err(GossipRefusal::Rate));
        assert!(l.admit(a, key, attest, 211, true, t).is_ok());
        assert_eq!(l.pending(attest), (1, 211));
        let b = PeerId::random();
        prove(&mut l, b, attest, t);
        assert!(!l.topics[ChainTopic::Tx.index()].inner.is_proven(&b));
        for _ in 0..16_384 {
            l.take_rate(&b, BudgetKey::Peer(b), attest, t).unwrap();
        }
        assert_eq!(l.take_rate(&b, BudgetKey::Peer(b), attest, t), Err(GossipRefusal::Rate));
    }
}
