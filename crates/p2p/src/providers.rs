//! The provider records a Kademlia server keeps for others: those of
//! [`crate::HostConfig::kad_provider_keys`], the wave relays' (wave-net,
//! [`crate::chain::wave_relays_key`]). A host that keeps none never gets
//! past [`Keeper::is_on`]: every record and provider stays refused, as
//! before, and Kademlia's configuration is the same.
//!
//! An ADD_PROVIDER gets no answer, so a sender never has to wait for one.
//! A record is therefore kept only in this shape and at this rate, so that
//! neither one peer nor the twenty records a key holds can take much of a
//! server or push its Kademlia answers over the 16 KiB a Kademlia message
//! may be:
//!
//! - **A budget per peer**, checked first, after the key and before any
//!   other work: [`provisional::PROVIDER_ADDS_PER_PEER`] records a peer
//!   per [`provisional::PROVIDER_ADD_WINDOW`]. A relay sends one every
//!   wave-net lookup interval (10 minutes). The budgets are kept for as
//!   many peers as the host's limiters keep
//!   ([`crate::HostConfig::limiter_peers`]: its connection caps with
//!   headroom), more than its connected peers and those admitted within a
//!   window can fill, so live peers never lock a newcomer out.
//! - **Its addresses**: at most [`provisional::MAX_PROVIDER_ADDRS`], each
//!   `/ip4|ip6/<ip>/tcp/<port>` or `/ip4|ip6/<ip>/udp/<port>/quic-v1`,
//!   optionally ending in `/p2p/<the provider itself>`, at most
//!   [`provisional::MAX_PROVIDER_ADDR_BYTES`] bytes, all at one IP address:
//!   the one the provider's own connection to this host comes from. No DNS
//!   name, no other host's address, no circuit or onion address, and on a
//!   public network ([`crate::HostConfig::announce_private_addrs`] off) a
//!   public unicast address only ([`is_public_ip`]).
//! - **One record per source network and key** (an IPv4 /24, an IPv6
//!   /48): a newer record from the same network replaces the older, so a
//!   relay restarted under a fresh identity replaces its old record at
//!   once. Not on a private network, where a devnet's relays all share
//!   127.0.0.1.
//! - **At most [`provisional::MAX_PROVIDERS_PER_KEY`] a key** (Kademlia's
//!   memory store's own bound), each kept [`provisional::KAD_PROVIDER_TTL`]
//!   from its last announcement. Expired records go first. When the key is
//!   full, a record from a new network takes the place of one picked at
//!   random, so records that came first and keep renewing hold no place for
//!   good. A source group (an IPv4 /24, an IPv6 /32) makes room this way
//!   at most once per [`provisional::PROVIDER_EVICT_EVERY`], so cycling
//!   through networks evicts no faster than the attacker has groups.
//!   Honest relays at one hosting company's IPv6 /32 share that one
//!   eviction once a key is full.
//!
//! What remains: an attacker with many source groups can still crowd a
//! full key, and a host in a relay's /24 can replace its record (each try
//! a new peer through the host's admission). The test
//! `squatters_and_churners_never_lock_out_honest_relays` plays out six
//! hours against five honest relays renewing every 10 minutes: twenty
//! squatters renewing every 50 minutes leave them held at one server more
//! than 75% of the time, and 40 groups announcing every minute, staggered,
//! more than 30%. A relay's lookup asks the 20 or so servers closest to
//! the key every round, and relays that meet once find more of each other
//! through their own mesh.
//!
//! What each record did is counted ([`ProviderRecordStats`],
//! [`crate::HostHandle::provider_records`]); evictions, replacements and
//! refusals are logged at most once per [`provisional::PROVIDER_LOG_EVERY`].
//!
//! **What relays cost a rack.** Each relay of a chain announces itself
//! and looks the others up at the 20 or so Kademlia servers closest to the
//! chain's relays key (and a few on the way to them), once a wave-net
//! lookup interval (10 minutes), over a connection that closes after 10 s
//! idle. So each round is a new inbound peer at each of those servers, out
//! of the same admission bucket validators use (a rack admits 6 new peers a
//! second, bursts of 256). With R relays that is R/600 new peers a second
//! at each, and about R/60 connections open at once: 0.02 a second for the
//! 2 to 10 relays 6529 runs when wave-net starts (0.3% of the bucket), 0.17
//! for 100 (3%), 1.7 for 1,000 (28%). Give peers that speak only Kademlia
//! their own bucket before relays number in the hundreds.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use libp2p::kad::store::RecordStore;
use libp2p::kad::ProviderRecord;
use libp2p::multiaddr::Protocol;
use libp2p::{Multiaddr, PeerId};

use crate::provisional;

/// What a host did with the provider records peers sent it, each count
/// since the host started ([`crate::HostHandle::provider_records`]). All
/// zero on a host that keeps no records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProviderRecordStats {
    /// Kept: a provider new to the key, with room for it.
    pub kept: u64,
    /// Renewed by their own provider (the record is replaced in place, and
    /// its hour starts again).
    pub renewed: u64,
    /// Kept in place of a record from the same source network.
    pub replaced: u64,
    /// Kept in place of a record picked at random, the key being full.
    pub evicted: u64,
    /// Expired records removed before a new one was counted.
    pub expired: u64,
    /// Refused: a key this host keeps no records of.
    pub refused_key: u64,
    /// Refused: past the peer's budget
    /// ([`provisional::PROVIDER_ADDS_PER_PEER`]).
    pub refused_rate: u64,
    /// Refused: no address this host keeps (shape, size, source IP,
    /// public).
    pub refused_addresses: u64,
    /// Refused: the key was full and the record's source group had made
    /// room within [`provisional::PROVIDER_EVICT_EVERY`].
    pub refused_full: u64,
}

/// The counts, locked.
pub(crate) fn lock(stats: &Mutex<ProviderRecordStats>) -> MutexGuard<'_, ProviderRecordStats> {
    stats.lock().unwrap_or_else(|e| e.into_inner())
}

/// The IP address a connection comes from: its remote address's first
/// component, canonical (an IPv4-mapped IPv6 address is the IPv4 one).
/// None through a relay's circuit, nor over Tor or memory, which have no
/// IP address.
pub(crate) fn source_ip(remote: &Multiaddr) -> Option<IpAddr> {
    if remote.iter().any(|p| matches!(p, Protocol::P2pCircuit)) {
        return None;
    }
    match remote.iter().next()? {
        Protocol::Ip4(ip) => Some(IpAddr::V4(ip)),
        Protocol::Ip6(ip) => Some(ip.to_canonical()),
        _ => None,
    }
}

/// Whether `ip` is a public unicast address. IPv4: none of "this network"
/// (0/8), private (10/8, 172.16/12, 192.168/16), shared CGNAT (100.64/10),
/// loopback, link-local, IETF protocol assignments (192.0.0/24),
/// documentation (192.0.2/24, 198.51.100/24, 203.0.113/24), the 6to4 relay
/// anycast (192.88.99/24), benchmarking (198.18/15), multicast, reserved
/// (240/4) or broadcast. IPv6: global unicast (2000::/3) only, which
/// leaves out IPv4-mapped and -compatible addresses, NAT64 (64:ff9b::/96),
/// unique-local, link-local, multicast, loopback and the discard prefix;
/// and within it not the IETF protocol assignments (2001::/23: Teredo,
/// benchmarking, ORCHID), documentation (2001:db8::/32, 3fff::/20) or 6to4
/// (2002::/16).
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(a == 0
                || ip.is_private()
                || a == 127
                || (a == 100 && (64..128).contains(&b))
                || (a == 169 && b == 254)
                || (a == 192 && b == 0 && (c == 0 || c == 2))
                || (a == 192 && b == 88 && c == 99)
                || (a == 198 && (b == 18 || b == 19))
                || (a == 198 && b == 51 && c == 100)
                || (a == 203 && b == 0 && c == 113)
                || a >= 224)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            (s[0] & 0xe000) == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
        }
    }
}

/// The IP address of `addr` if it has a provider address's shape:
/// `/ip4|ip6/<ip>/tcp/<port>` or `/ip4|ip6/<ip>/udp/<port>/quic-v1`, a
/// port that is not 0, then nothing or `/p2p/<provider>`, at most
/// [`provisional::MAX_PROVIDER_ADDR_BYTES`] bytes.
fn shaped_ip(addr: &Multiaddr, provider: &PeerId) -> Option<IpAddr> {
    if addr.len() > provisional::MAX_PROVIDER_ADDR_BYTES {
        return None;
    }
    let mut parts = addr.iter();
    let ip = match parts.next()? {
        Protocol::Ip4(ip) => IpAddr::V4(ip),
        Protocol::Ip6(ip) => IpAddr::V6(ip),
        _ => return None,
    };
    match parts.next()? {
        Protocol::Tcp(port) if port != 0 => {}
        Protocol::Udp(port) if port != 0 => {
            if !matches!(parts.next()?, Protocol::QuicV1) {
                return None;
            }
        }
        _ => return None,
    }
    match parts.next() {
        None => Some(ip),
        Some(Protocol::P2p(p)) if p == *provider && parts.next().is_none() => Some(ip),
        Some(_) => None,
    }
}

/// The addresses of `provider`'s record that a server keeps, from `addrs`
/// in their order, each once: those of a provider address's shape
/// ([`shaped_ip`]) at one of `sources` (the IP addresses the provider's
/// connections to this host come from, each canonical), public unless
/// `private`, all at the first such IP address; at most
/// [`provisional::MAX_PROVIDER_ADDRS`]. An announced IPv4-mapped address
/// never equals a canonical source, so it is never kept.
pub(crate) fn kept_addresses(
    addrs: impl IntoIterator<Item = Multiaddr>,
    provider: &PeerId,
    sources: &[IpAddr],
    private: bool,
) -> Vec<Multiaddr> {
    let mut kept: Vec<Multiaddr> = Vec::new();
    let mut at: Option<IpAddr> = None;
    for a in addrs {
        if kept.len() == provisional::MAX_PROVIDER_ADDRS {
            break;
        }
        let Some(ip) = shaped_ip(&a, provider) else { continue };
        if !sources.contains(&ip) || !(private || is_public_ip(ip)) || at.is_some_and(|first| first != ip) {
            continue;
        }
        if !kept.contains(&a) {
            at = Some(ip);
            kept.push(a);
        }
    }
    kept
}

/// A source network, one record a key: an IPv4 /24 or an IPv6 /48.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Network {
    V4([u8; 3]),
    V6([u16; 3]),
}

/// A source group, one eviction per [`provisional::PROVIDER_EVICT_EVERY`]:
/// an IPv4 /24 or an IPv6 /32 (a /48 is cheap to come by; a /32 is an
/// ISP's or a hosting company's).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Group {
    V4([u8; 3]),
    V6([u16; 2]),
}

/// The source network of `ip`.
pub(crate) fn network_of(ip: IpAddr) -> Network {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            Network::V4([a, b, c])
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            Network::V6([s[0], s[1], s[2]])
        }
    }
}

impl Network {
    /// Its source group.
    fn group(self) -> Group {
        match self {
            Network::V4(n) => Group::V4(n),
            Network::V6([a, b, _]) => Group::V6([a, b]),
        }
    }
}

/// The source network of a record this host keeps: that of its addresses'
/// one IP address ([`kept_addresses`]).
fn record_network(r: &ProviderRecord) -> Option<Network> {
    r.addresses.first().and_then(|a| shaped_ip(a, &r.provider)).map(network_of)
}

/// How a new record is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// A provider new to the key, with room for it.
    Kept,
    /// Its provider's earlier record, renewed in place.
    Renewed,
    /// In place of a record from the same source network.
    Replaced,
    /// In place of a record picked at random, the key being full.
    Evicted,
}

/// Why a record was not kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// A key the host keeps no records of.
    Key,
    /// Past its peer's budget.
    Rate,
    /// No address the host keeps.
    Addresses,
    /// The key is full, and the record's source group made room within
    /// [`provisional::PROVIDER_EVICT_EVERY`] (or too many groups did).
    Full,
}

/// What a new record does to the records its key holds: the providers
/// whose records go first, how it is kept, and how many of those removed
/// had expired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Admission {
    pub(crate) remove: Vec<PeerId>,
    pub(crate) outcome: Outcome,
    pub(crate) expired: usize,
}

/// When each source group last made room on a full key. At most
/// [`provisional::MAX_EVICTING_GROUPS`] groups are remembered; past it, and
/// with none of them [`provisional::PROVIDER_EVICT_EVERY`] old, no group
/// makes room.
pub(crate) type Evictions = HashMap<Group, Instant>;

/// Whether the source group `g` may make room at `now`: not if it did
/// within [`provisional::PROVIDER_EVICT_EVERY`]. Noted if so.
fn may_evict(evictions: &mut Evictions, g: Group, now: Instant) -> bool {
    let every = provisional::PROVIDER_EVICT_EVERY;
    let recent = |t: &Instant| now.saturating_duration_since(*t) < every;
    if evictions.get(&g).is_some_and(recent) {
        return false;
    }
    if !evictions.contains_key(&g) && evictions.len() >= provisional::MAX_EVICTING_GROUPS {
        evictions.retain(|_, t| recent(t));
        if evictions.len() >= provisional::MAX_EVICTING_GROUPS {
            return false;
        }
    }
    evictions.insert(g, now);
    true
}

/// What `new` (its addresses already [`kept_addresses`]) does to `held`,
/// the records its key holds at `now`: expired ones go; with
/// `per_network`, a record of another provider from `new`'s source network
/// goes; and a provider new to a full key
/// ([`provisional::MAX_PROVIDERS_PER_KEY`]) takes the place of the record
/// `pick(n)` names among the n held (any index; taken modulo n), if its
/// source group may make room ([`Evictions`]; always on a private
/// network). After the removals Kademlia's store keeps `new`, never more
/// than its bound.
pub(crate) fn admit(
    held: &[ProviderRecord],
    new: &ProviderRecord,
    now: Instant,
    per_network: bool,
    evictions: &mut Evictions,
    pick: impl FnOnce(usize) -> usize,
) -> Result<Admission, Refusal> {
    let mut remove: Vec<PeerId> = held.iter().filter(|r| r.is_expired(now)).map(|r| r.provider).collect();
    let expired = remove.len();
    let live: Vec<&ProviderRecord> = held.iter().filter(|r| !r.is_expired(now)).collect();
    let net = record_network(new);
    let same_network: Vec<PeerId> = live
        .iter()
        .filter(|r| per_network && net.is_some() && r.provider != new.provider && record_network(r) == net)
        .map(|r| r.provider)
        .collect();
    let renewing = live.iter().any(|r| r.provider == new.provider);
    let outcome = if !same_network.is_empty() {
        remove.extend(same_network);
        Outcome::Replaced
    } else if renewing {
        Outcome::Renewed
    } else if live.len() >= provisional::MAX_PROVIDERS_PER_KEY {
        if per_network && !net.is_some_and(|n| may_evict(evictions, n.group(), now)) {
            return Err(Refusal::Full);
        }
        remove.push(live[pick(live.len()) % live.len()].provider);
        Outcome::Evicted
    } else {
        Outcome::Kept
    };
    Ok(Admission { remove, outcome, expired })
}

impl ProviderRecordStats {
    /// Counts a record kept as `admission` says.
    pub(crate) fn count(&mut self, admission: &Admission) {
        self.expired += admission.expired as u64;
        match admission.outcome {
            Outcome::Kept => self.kept += 1,
            Outcome::Renewed => self.renewed += 1,
            Outcome::Replaced => self.replaced += 1,
            Outcome::Evicted => self.evicted += 1,
        }
    }

    /// Counts a record refused.
    pub(crate) fn refused(&mut self, why: Refusal) {
        match why {
            Refusal::Key => self.refused_key += 1,
            Refusal::Rate => self.refused_rate += 1,
            Refusal::Addresses => self.refused_addresses += 1,
            Refusal::Full => self.refused_full += 1,
        }
    }

    /// The counts worth a log line when they grow: evictions, replacements
    /// and refusals (not new records, renewals or expiries).
    fn notable(&self) -> [u64; 6] {
        [self.replaced, self.evicted, self.refused_key, self.refused_rate, self.refused_addresses, self.refused_full]
    }
}

/// How a Kademlia server keeps provider records for others: its keys
/// ([`crate::HostConfig::kad_provider_keys`]; none on a host that is no
/// Kademlia server), each peer's budget, each source group's last eviction,
/// the counts, and its last log line.
pub(crate) struct Keeper {
    keys: Vec<Vec<u8>>,
    private: bool,
    max_peers: usize,
    budget: HashMap<PeerId, (Instant, u32)>,
    evictions: Evictions,
    stats: Arc<Mutex<ProviderRecordStats>>,
    logged: Option<(Instant, [u64; 6])>,
}

impl Keeper {
    /// A keeper of `keys`' records, on a private network (a devnet: private
    /// addresses kept, no one record per network) or not, keeping the
    /// budgets of at most `max_peers` peers (the host's
    /// [`crate::HostConfig::limiter_peers`]), counting in `stats`.
    pub(crate) fn new(
        keys: Vec<Vec<u8>>,
        private: bool,
        max_peers: usize,
        stats: Arc<Mutex<ProviderRecordStats>>,
    ) -> Self {
        Self { keys, private, max_peers, budget: HashMap::new(), evictions: HashMap::new(), stats, logged: None }
    }

    /// The most peers whose budgets it keeps.
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.max_peers
    }

    /// The keys it keeps records of.
    #[cfg(test)]
    pub(crate) fn keys(&self) -> &[Vec<u8>] {
        &self.keys
    }

    /// Whether it keeps any: a host that keeps none ignores every
    /// ADD_PROVIDER, as before.
    pub(crate) fn is_on(&self) -> bool {
        !self.keys.is_empty()
    }

    /// The first step of an ADD_PROVIDER from `provider` for `key` at
    /// `now`, before any other work: whether the host goes on with it. A
    /// key it keeps, within the peer's budget
    /// ([`provisional::PROVIDER_ADDS_PER_PEER`] a
    /// [`provisional::PROVIDER_ADD_WINDOW`]). The budgets of at most
    /// `max_peers` peers are kept; past it, with none of them a window old
    /// (more peers than the host connects to and admits in a window), a new
    /// peer is refused. Counted.
    pub(crate) fn takes(&mut self, key: &[u8], provider: PeerId, now: Instant) -> bool {
        let taken = if !self.keys.iter().any(|k| k.as_slice() == key) {
            Err(Refusal::Key)
        } else if self.within_budget(provider, now) {
            Ok(())
        } else {
            Err(Refusal::Rate)
        };
        match taken {
            Ok(()) => true,
            Err(why) => {
                lock(&self.stats).refused(why);
                self.log(now);
                false
            }
        }
    }

    fn within_budget(&mut self, provider: PeerId, now: Instant) -> bool {
        let window = provisional::PROVIDER_ADD_WINDOW;
        let fresh = |start: &Instant| now.saturating_duration_since(*start) < window;
        if let Some((start, n)) = self.budget.get_mut(&provider) {
            if !fresh(start) {
                (*start, *n) = (now, 1);
                return true;
            }
            if *n < provisional::PROVIDER_ADDS_PER_PEER {
                *n += 1;
                return true;
            }
            return false;
        }
        if self.budget.len() >= self.max_peers {
            self.budget.retain(|_, (start, _)| fresh(start));
            if self.budget.len() >= self.max_peers {
                return false;
            }
        }
        self.budget.insert(provider, (now, 1));
        true
    }

    /// The second step, after [`Keeper::takes`]: keeps `record` in `store`
    /// with the addresses [`kept_addresses`] keeps (`sources`: the IP
    /// addresses its provider's connections come from), for
    /// [`provisional::KAD_PROVIDER_TTL`] from `now`, in the place
    /// [`admit`] gives it (`pick` picks the record a full key loses).
    /// Counted, and logged at most once per
    /// [`provisional::PROVIDER_LOG_EVERY`].
    pub(crate) fn keep(
        &mut self,
        store: &mut impl RecordStore,
        record: ProviderRecord,
        sources: &[IpAddr],
        now: Instant,
        pick: impl FnOnce(usize) -> usize,
    ) -> Result<Outcome, Refusal> {
        let kept = self.place(store, record, sources, now, pick);
        match &kept {
            Ok(admission) => lock(&self.stats).count(admission),
            Err(why) => lock(&self.stats).refused(*why),
        }
        self.log(now);
        kept.map(|a| a.outcome)
    }

    fn place(
        &mut self,
        store: &mut impl RecordStore,
        record: ProviderRecord,
        sources: &[IpAddr],
        now: Instant,
        pick: impl FnOnce(usize) -> usize,
    ) -> Result<Admission, Refusal> {
        let addresses = kept_addresses(record.addresses, &record.provider, sources, self.private);
        if addresses.is_empty() {
            return Err(Refusal::Addresses);
        }
        let expires = Some(now + provisional::KAD_PROVIDER_TTL);
        let record = ProviderRecord { addresses, expires, ..record };
        let held = store.providers(&record.key);
        let admission = admit(&held, &record, now, !self.private, &mut self.evictions, pick)?;
        for p in &admission.remove {
            store.remove_provider(&record.key, p);
        }
        // Never refused after the removals: the key has room, and the host
        // keeps a key or two (the store keeps 1,024).
        store.add_provider(record).map_err(|_| Refusal::Full)?;
        Ok(admission)
    }

    /// One log line with the counts, when evictions, replacements or
    /// refusals grew since the last, at most once per
    /// [`provisional::PROVIDER_LOG_EVERY`].
    fn log(&mut self, now: Instant) {
        if self.logged.is_some_and(|(at, _)| now.saturating_duration_since(at) < provisional::PROVIDER_LOG_EVERY) {
            return;
        }
        let s = *lock(&self.stats);
        if self.logged.map_or([0; 6], |(_, before)| before) == s.notable() {
            return;
        }
        tracing::info!(
            kept = s.kept,
            renewed = s.renewed,
            replaced = s.replaced,
            evicted = s.evicted,
            expired = s.expired,
            refused_key = s.refused_key,
            refused_rate = s.refused_rate,
            refused_addresses = s.refused_addresses,
            refused_full = s.refused_full,
            "wave relay provider records since this host started"
        );
        self.logged = Some((now, s.notable()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::kad::store::MemoryStore;
    use libp2p::kad::RecordKey;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::Duration;

    const KEY: &[u8] = b"/6529/validator/1/0000000000000007/wave/relays";

    fn addr(s: &str) -> Multiaddr {
        s.parse().unwrap()
    }

    fn record(provider: PeerId, addrs: &[&str], expires: Option<Instant>) -> ProviderRecord {
        ProviderRecord {
            key: RecordKey::new(&KEY),
            provider,
            expires,
            addresses: addrs.iter().map(|a| addr(a)).collect(),
        }
    }

    /// A relay address in the private /24 number `n`, 10.0.n/24. The
    /// placement rules ([`admit`]) look at networks and groups, not at
    /// whether an address is public, so these tests need no public address.
    fn at(n: u8) -> String {
        format!("/ip4/10.0.{n}.4/tcp/7201")
    }

    /// A relay address in /48 number `n` of 2001:4860::/32, a public
    /// resolver's prefix that scripts/scrub_check.py allows, for the keeper,
    /// which keeps public addresses only.
    fn at6(n: u16) -> String {
        format!("/ip6/2001:4860:{n:x}::4/tcp/7201")
    }

    /// The source IP of [`at6`]`(n)`.
    fn ip6(n: u16) -> IpAddr {
        format!("2001:4860:{n:x}::4").parse().unwrap()
    }

    /// The first and last addresses of the IPv4 range `start/len`, and the
    /// addresses just before and just after it, where there are any.
    fn v4_range(start: &str, len: u32) -> (IpAddr, IpAddr, Option<IpAddr>, Option<IpAddr>) {
        let first = u32::from(start.parse::<Ipv4Addr>().unwrap());
        let last = first + (u32::MAX >> len);
        let ip = |n: u32| IpAddr::V4(Ipv4Addr::from(n));
        (ip(first), ip(last), first.checked_sub(1).map(ip), last.checked_add(1).map(ip))
    }

    /// The same for the IPv6 range `start/len`.
    fn v6_range(start: &str, len: u32) -> (IpAddr, IpAddr, Option<IpAddr>, Option<IpAddr>) {
        let first = u128::from(start.parse::<Ipv6Addr>().unwrap());
        let last = first + (u128::MAX >> len);
        let ip = |n: u128| IpAddr::V6(Ipv6Addr::from(n));
        (ip(first), ip(last), first.checked_sub(1).map(ip), last.checked_add(1).map(ip))
    }

    /// (f) A record keeps IP addresses at the provider's own source IP,
    /// of the allowed shapes only: no DNS name (long or short), no other
    /// host's address, no IPv4-mapped form, no circuit, onion or memory
    /// address, nothing over the byte limit, at most two, each once.
    #[test]
    fn a_record_keeps_a_few_addresses_at_its_source_ip() {
        let p = PeerId::random();
        let other = PeerId::random();
        let src: Vec<IpAddr> = vec!["8.8.4.4".parse().unwrap()];
        let long_dns = format!("/dns4/{}/tcp/1", "a".repeat(3_900));
        let given = [
            "/dns4/relay.example/tcp/7201".to_string(),
            long_dns,
            "/ip4/8.8.8.8/tcp/7201".into(),
            "/ip6/::ffff:8.8.4.4/tcp/7201".into(),
            "/ip4/8.8.4.4/tcp/0".into(),
            "/ip4/8.8.4.4/tcp/7201/ws".into(),
            format!("/ip4/8.8.4.4/tcp/7201/p2p/{other}"),
            "/ip4/8.8.4.4/udp/7201".into(),
            "/ip4/8.8.4.4/tcp/7201/p2p-circuit".into(),
            format!("/ip4/8.8.4.4/tcp/7201/p2p/{p}"),
            format!("/ip4/8.8.4.4/tcp/7201/p2p/{p}"),
            "/ip4/8.8.4.4/udp/7201/quic-v1".into(),
            "/ip4/8.8.4.4/tcp/7202".into(),
        ];
        let addrs: Vec<Multiaddr> = given.iter().map(|a| addr(a)).collect();
        let kept = kept_addresses(addrs.clone(), &p, &src, false);
        assert_eq!(kept, vec![addr(&format!("/ip4/8.8.4.4/tcp/7201/p2p/{p}")), addr("/ip4/8.8.4.4/udp/7201/quic-v1")]);
        assert_eq!(provisional::MAX_PROVIDER_ADDRS, 2);
        // From another source IP: nothing. No source at all (a circuit,
        // Tor, memory): nothing.
        assert!(kept_addresses(addrs.clone(), &p, &["8.8.8.9".parse().unwrap()], false).is_empty());
        assert!(kept_addresses(addrs, &p, &[], false).is_empty());
        // A private address only on a private network, and still only at
        // the source IP.
        let lo = [addr("/ip4/127.0.0.1/tcp/1"), addr("/ip4/127.0.0.2/tcp/1")];
        let src_lo = ["127.0.0.1".parse().unwrap()];
        assert!(kept_addresses(lo.clone(), &p, &src_lo, false).is_empty());
        assert_eq!(kept_addresses(lo, &p, &src_lo, true), vec![addr("/ip4/127.0.0.1/tcp/1")]);
        // All at the first source IP that matches, though the provider
        // connects from two.
        let two = [addr("/ip4/8.8.4.4/tcp/1"), addr("/ip4/1.1.1.1/tcp/1"), addr("/ip4/8.8.4.4/tcp/2")];
        let srcs = ["1.1.1.1".parse().unwrap(), "8.8.4.4".parse().unwrap()];
        let both = vec![addr("/ip4/8.8.4.4/tcp/1"), addr("/ip4/8.8.4.4/tcp/2")];
        assert_eq!(kept_addresses(two, &p, &srcs, false), both);
        // IPv6, and the longest allowed address fits the byte limit.
        let wide = widest_peer();
        let v6 = addr(&format!("/ip6/2001:4860:ffff:ffff:ffff:ffff:ffff:ffff/udp/65535/quic-v1/p2p/{wide}"));
        let src6 = ["2001:4860:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()];
        assert!(v6.len() <= provisional::MAX_PROVIDER_ADDR_BYTES, "{}", v6.len());
        assert_eq!(kept_addresses([v6.clone()], &wide, &src6, false), vec![v6]);
    }

    /// (f) The connection's source IP, canonical; none through a circuit,
    /// over Tor or memory.
    #[test]
    fn a_connection_s_source_ip() {
        assert_eq!(source_ip(&addr("/ip4/8.8.4.4/tcp/50000")), Some("8.8.4.4".parse().unwrap()));
        assert_eq!(source_ip(&addr("/ip6/::ffff:8.8.4.4/tcp/50000")), Some("8.8.4.4".parse().unwrap()));
        assert_eq!(source_ip(&addr("/ip6/2001:4860::1/udp/1/quic-v1")), Some("2001:4860::1".parse().unwrap()));
        let relay = PeerId::random();
        assert_eq!(source_ip(&addr(&format!("/ip4/8.8.4.4/tcp/1/p2p/{relay}/p2p-circuit"))), None);
        assert_eq!(source_ip(&addr(&format!("/p2p/{relay}"))), None);
        assert_eq!(source_ip(&addr(&format!("/onion3/{}:4001", "a".repeat(56)))), None);
        assert_eq!(source_ip(&addr("/memory/1")), None);
        assert_eq!(source_ip(&addr("/dns4/a.example/tcp/1")), None);
    }

    /// (f) Public unicast addresses only. Each IPv4 range refused, and each
    /// range refused within IPv6's global unicast, is refused at its first
    /// and last address, and the addresses just outside it, computed from
    /// the range, are public: the tests write out no public host's address.
    #[test]
    fn public_ips_only() {
        for ip in ["8.8.4.4", "1.1.1.1", "2001:4860::1", "2606:4700:4700::1111"] {
            assert!(is_public_ip(ip.parse().unwrap()), "{ip}");
        }
        let v4 = [
            ("0.0.0.0", 8),
            ("10.0.0.0", 8),
            ("100.64.0.0", 10),
            ("127.0.0.0", 8),
            ("169.254.0.0", 16),
            ("172.16.0.0", 12),
            ("192.0.0.0", 24),
            ("192.0.2.0", 24),
            ("192.88.99.0", 24),
            ("192.168.0.0", 16),
            ("198.18.0.0", 15),
            ("198.51.100.0", 24),
            ("203.0.113.0", 24),
            ("224.0.0.0", 3),
        ];
        let v6 = [("2001::", 23), ("2001:db8::", 32), ("2002::", 16), ("3fff::", 20)];
        let v4 = v4.iter().map(|(s, l)| (s, v4_range(s, *l)));
        let v6 = v6.iter().map(|(s, l)| (s, v6_range(s, *l)));
        for (start, (first, last, before, after)) in v4.chain(v6) {
            assert!(!is_public_ip(first) && !is_public_ip(last), "{start}");
            for outside in [before, after].into_iter().flatten() {
                assert!(is_public_ip(outside), "{outside}, just outside the range at {start}");
            }
        }
        // IPv6's global unicast, 2000::/3, ends at its edges.
        let (first, last, before, after) = v6_range("2000::", 3);
        assert!(is_public_ip(first) && is_public_ip(last));
        assert!(!is_public_ip(before.unwrap()) && !is_public_ip(after.unwrap()));
        for ip in [
            "::",
            "::1",
            "::ffff:8.8.4.4",
            "::8.8.4.4",
            "64:ff9b::808:404",
            "64:ff9b:1::1",
            "100::1",
            "fc00::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001::1",
            "2001:2::1",
            "2001:10::1",
            "2001:db8::1",
            "2002:808:404::1",
            "3fff::1",
        ] {
            assert!(!is_public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    /// (c) A full key: a provider from a new network takes the place of the
    /// record the pick names, so twenty that came first and keep renewing
    /// hold nothing for good; the twenty-first never makes the key hold
    /// more. A renewal stays in place; a newer record from the same
    /// network replaces the older.
    #[test]
    fn a_full_key_makes_room_and_squatters_hold_nothing() {
        let now = Instant::now();
        let later = Some(now + Duration::from_secs(3_600));
        let squatters: Vec<ProviderRecord> = (0..20).map(|n| record(PeerId::random(), &[&at(n)], later)).collect();
        assert_eq!(provisional::MAX_PROVIDERS_PER_KEY, 20);
        assert_eq!(
            libp2p::kad::store::MemoryStoreConfig::default().max_providers_per_key,
            provisional::MAX_PROVIDERS_PER_KEY,
            "Kademlia's store keeps as many a key"
        );
        let ev = &mut Evictions::new();
        let newcomer = record(PeerId::random(), &[&at(100)], later);
        let a = admit(&squatters, &newcomer, now, true, ev, |n| {
            assert_eq!(n, 20);
            7
        });
        assert_eq!(a, Ok(Admission { remove: vec![squatters[7].provider], outcome: Outcome::Evicted, expired: 0 }));
        // Out-of-range picks wrap (another group: 8.8.101/24).
        let other = record(PeerId::random(), &[&at(101)], later);
        assert_eq!(admit(&squatters, &other, now, true, ev, |_| 27).unwrap().remove, vec![squatters[7].provider]);
        // A squatter's renewal is a renewal, nothing more.
        let renewal = record(squatters[3].provider, &[&at(3)], later);
        let r = admit(&squatters, &renewal, now, true, ev, |_| unreachable!()).unwrap();
        assert_eq!((r.outcome, r.remove.len()), (Outcome::Renewed, 0));
        // A newer record from a squatter's /24 (another host in it, or the
        // same relay under a fresh identity) replaces it.
        let neighbour = record(PeerId::random(), &["/ip4/10.0.5.99/tcp/1"], later);
        let n = admit(&squatters, &neighbour, now, true, ev, |_| unreachable!());
        assert_eq!(n, Ok(Admission { remove: vec![squatters[5].provider], outcome: Outcome::Replaced, expired: 0 }));
        // ... and so does a renewal from a network another record holds.
        let moved = record(squatters[1].provider, &["/ip4/10.0.2.1/tcp/1"], later);
        let m = admit(&squatters, &moved, now, true, ev, |_| unreachable!()).unwrap();
        assert_eq!(m.remove, vec![squatters[2].provider]);
        // IPv6: one per /48.
        let v6 = [record(PeerId::random(), &["/ip6/2001:4860:1:2::1/tcp/1"], later)];
        let v6_same = record(PeerId::random(), &["/ip6/2001:4860:1:ffff::9/tcp/1"], later);
        let v6_next = record(PeerId::random(), &["/ip6/2001:4860:2::1/tcp/1"], later);
        assert_eq!(admit(&v6, &v6_same, now, true, ev, |_| unreachable!()).unwrap().outcome, Outcome::Replaced);
        assert_eq!(admit(&v6, &v6_next, now, true, ev, |_| unreachable!()).unwrap().outcome, Outcome::Kept);
        // Room left: kept, nothing goes.
        let some = &squatters[..19];
        assert_eq!(admit(some, &newcomer, now, true, ev, |_| unreachable!()).unwrap().outcome, Outcome::Kept);
        // On a private network (a devnet's relays share 127.0.0.1) one per
        // provider, not per network, and no limit on making room.
        let loopback = |_| record(PeerId::random(), &["/ip4/127.0.0.1/tcp/1"], later);
        let lo: Vec<ProviderRecord> = (0..3).map(loopback).collect();
        let lo_new = record(PeerId::random(), &["/ip4/127.0.0.1/tcp/2"], later);
        assert_eq!(admit(&lo, &lo_new, now, false, ev, |_| unreachable!()).unwrap().outcome, Outcome::Kept);
        assert_eq!(admit(&lo, &lo_new, now, true, ev, |_| unreachable!()).unwrap().outcome, Outcome::Replaced);
        let lo_full: Vec<ProviderRecord> = (0..20).map(loopback).collect();
        for _ in 0..3 {
            assert_eq!(admit(&lo_full, &lo_new, now, false, ev, |_| 0).unwrap().outcome, Outcome::Evicted);
        }
    }

    /// (c) A source group makes room on a full key at most once per
    /// [`provisional::PROVIDER_EVICT_EVERY`]: an IPv4 /24, or an IPv6 /32
    /// however many /48s it has.
    #[test]
    fn a_source_group_makes_room_once_per_half_hour() {
        let now = Instant::now();
        let ttl = provisional::KAD_PROVIDER_TTL;
        let full: Vec<ProviderRecord> =
            (0..20).map(|n| record(PeerId::random(), &[&at(n)], Some(now + 2 * ttl))).collect();
        let ev = &mut Evictions::new();
        let from = |a: &str| record(PeerId::random(), &[a], Some(now + 2 * ttl));
        assert_eq!(admit(&full, &from(&at(100)), now, true, ev, |_| 0).unwrap().outcome, Outcome::Evicted);
        // Another host of the same /24, a minute later: refused.
        let later = now + Duration::from_secs(60);
        assert_eq!(admit(&full, &from("/ip4/10.0.100.9/tcp/1"), later, true, ev, |_| 0), Err(Refusal::Full));
        // Another /24: room.
        assert!(admit(&full, &from(&at(101)), later, true, ev, |_| 0).is_ok());
        // Half an hour on: room again.
        let every = provisional::PROVIDER_EVICT_EVERY;
        assert_eq!(every, ttl / 2);
        assert!(admit(&full, &from("/ip4/10.0.100.9/tcp/1"), now + every, true, ev, |_| 0).is_ok());
        // IPv6: the /48s of one /32 share one.
        assert!(admit(&full, &from("/ip6/2001:4860:1::1/tcp/1"), now, true, ev, |_| 0).is_ok());
        assert_eq!(admit(&full, &from("/ip6/2001:4860:2::1/tcp/1"), now, true, ev, |_| 0), Err(Refusal::Full));
        assert!(admit(&full, &from("/ip6/2606:4700:4700::1/tcp/1"), now, true, ev, |_| 0).is_ok());
        // Past the most groups remembered, none of them half an hour old:
        // no new group makes room; half an hour on, they are forgotten.
        let crowded = &mut Evictions::new();
        for g in 0..provisional::MAX_EVICTING_GROUPS {
            crowded.insert(Group::V6([0x2a00, g as u16]), now);
        }
        assert_eq!(admit(&full, &from(&at(100)), now, true, crowded, |_| 0), Err(Refusal::Full));
        assert!(admit(&full, &from(&at(100)), now + every, true, crowded, |_| 0).is_ok());
        assert_eq!(crowded.len(), 1);
    }

    /// (c) Squatting and churn, played out over six hours against five
    /// honest relays that announce every 10 minutes. Twenty records that
    /// came first and renew every 50 minutes leave the honest relays held
    /// more than 75% of the time, at each of four seeds. Forty source
    /// groups announcing every minute, each starting at its own minute,
    /// leave them held more than 30% of the time over four seeds. The key
    /// never holds more than 20.
    #[test]
    fn squatters_and_churners_never_lock_out_honest_relays() {
        let held_share = |squatters: usize, every: u64, staggered: bool, seed: u64| {
            let start = Instant::now();
            let ttl = provisional::KAD_PROVIDER_TTL;
            let ev = &mut Evictions::new();
            let attackers: Vec<PeerId> = (0..squatters).map(|_| PeerId::random()).collect();
            let honest: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
            let mut held: Vec<ProviderRecord> = Vec::new();
            let mut rng = Lcg(seed);
            let mut minutes_held = 0usize;
            let minutes = 360u64;
            for minute in 0..minutes {
                let now = start + Duration::from_secs(minute * 60);
                let mut round: Vec<(PeerId, String)> = Vec::new();
                for (i, a) in attackers.iter().enumerate() {
                    let begun = !staggered || minute >= i as u64 % 60;
                    if begun && minute % every == 0 {
                        round.push((*a, format!("/ip4/10.{}.{}.1/tcp/1", 1 + i / 256, i % 256)));
                    }
                }
                if minute % 10 == 5 {
                    for (i, h) in honest.iter().enumerate() {
                        round.push((*h, at(200 + i as u8)));
                    }
                }
                // In an order of their own each minute.
                for i in (1..round.len()).rev() {
                    round.swap(i, rng.below(i + 1));
                }
                for (p, a) in round {
                    let r = record(p, &[&a], Some(now + ttl));
                    let Ok(adm) = admit(&held, &r, now, true, ev, |n| rng.below(n)) else { continue };
                    held.retain(|h| !adm.remove.contains(&h.provider));
                    if let Some(h) = held.iter_mut().find(|h| h.provider == r.provider) {
                        *h = r;
                    } else {
                        held.push(r);
                    }
                    assert!(held.len() <= provisional::MAX_PROVIDERS_PER_KEY);
                }
                minutes_held += honest.iter().filter(|h| held.iter().any(|r| r.provider == **h)).count();
            }
            minutes_held as f64 / (5 * minutes) as f64
        };
        for seed in 1..=4 {
            let share = held_share(20, 50, false, seed);
            assert!(share > 0.75, "squatters, seed {seed}: honest relays held {share:.2} of the time");
        }
        let churned: f64 = (1..=4).map(|seed| held_share(40, 1, true, seed)).sum::<f64>() / 4.0;
        assert!(churned > 0.3, "churners: honest relays held {churned:.2} of the time");
    }

    /// (d) After the TTL a record is gone: the next record removes every
    /// expired one first, and an expired record never takes a place. The
    /// store's records carry Kademlia's `Instant` (std's), which a paused
    /// tokio clock does not move, so the tests move `now` themselves.
    #[test]
    fn records_end_after_the_ttl() {
        let now = Instant::now();
        let ttl = provisional::KAD_PROVIDER_TTL;
        let full: Vec<ProviderRecord> = (0..20).map(|n| record(PeerId::random(), &[&at(n)], Some(now + ttl))).collect();
        let newcomer = record(PeerId::random(), &[&at(100)], Some(now + 2 * ttl));
        let ev = &mut Evictions::new();
        let just_before = admit(&full, &newcomer, now + ttl - Duration::from_secs(1), true, ev, |_| 0).unwrap();
        assert_eq!((just_before.outcome, just_before.expired), (Outcome::Evicted, 0));
        let after = admit(&full, &newcomer, now + ttl + Duration::from_secs(1), true, ev, |_| unreachable!()).unwrap();
        assert_eq!(after.outcome, Outcome::Kept);
        assert_eq!(after.expired, 20);
        assert_eq!(after.remove.len(), 20);
        // An expired record of the same network or provider is just gone.
        let same = record(full[4].provider, &[&at(4)], Some(now + 2 * ttl));
        assert_eq!(admit(&full, &same, now + 2 * ttl, true, ev, |_| unreachable!()).unwrap().outcome, Outcome::Kept);
        // The TTL fits six of a relay's renewals (wave-net's lookup
        // interval, 10 minutes).
        assert_eq!(ttl, Duration::from_secs(6 * 600));
        let mut s = ProviderRecordStats::default();
        s.count(&after);
        assert_eq!(s, ProviderRecordStats { kept: 1, expired: 20, ..Default::default() });
    }

    /// A small seeded generator for the simulations.
    struct Lcg(u64);

    impl Lcg {
        /// An index below `n`.
        fn below(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as usize % n
        }
    }

    fn keeper(private: bool) -> (Keeper, Arc<Mutex<ProviderRecordStats>>) {
        let stats = Arc::new(Mutex::new(ProviderRecordStats::default()));
        (Keeper::new(vec![KEY.to_vec()], private, 64, stats.clone()), stats)
    }

    /// (c, d) The keeper on Kademlia's own memory store: each record gets
    /// its hour from its last announcement; the twenty-first provider takes
    /// the place of one the pick names, removed from the store first; a
    /// newer record from the same network replaces the older; an expired record
    /// is gone from the store before the next is placed. Counted.
    #[test]
    fn the_keeper_on_kademlia_s_store() {
        let (mut k, stats) = keeper(false);
        let mut store = MemoryStore::new(PeerId::random());
        let key = RecordKey::new(&KEY);
        let now = Instant::now();
        let ttl = provisional::KAD_PROVIDER_TTL;
        let peers: Vec<PeerId> = (0..22).map(|_| PeerId::random()).collect();
        for (i, p) in peers.iter().take(20).enumerate() {
            let r = record(*p, &[&at6(i as u16)], None);
            assert_eq!(k.keep(&mut store, r, &[ip6(i as u16)], now, |_| unreachable!()), Ok(Outcome::Kept));
        }
        let held = store.providers(&key);
        assert_eq!(held.len(), 20);
        assert!(held.iter().all(|r| r.expires == Some(now + ttl)), "an hour from now");
        // The twenty-first: the pick names one, which goes.
        let named = held[3].provider;
        let r = record(peers[20], &[&at6(20)], None);
        assert_eq!(k.keep(&mut store, r, &[ip6(20)], now, |_| 3), Ok(Outcome::Evicted));
        let held = store.providers(&key);
        assert_eq!(held.len(), 20);
        assert!(held.iter().any(|r| r.provider == peers[20]) && !held.iter().any(|r| r.provider == named));
        // Another host of the 21st's /48 (2001:4860:14::/48) replaces it,
        // and another after it: the same network replaces, whatever the
        // group's evictions.
        let r = record(peers[21], &["/ip6/2001:4860:14::99/tcp/1"], None);
        assert_eq!(k.keep(&mut store, r, &["2001:4860:14::99".parse().unwrap()], now, |_| 0), Ok(Outcome::Replaced));
        let r = record(PeerId::random(), &["/ip6/2001:4860:14::7/tcp/1"], None);
        let mid = now + Duration::from_secs(60);
        assert_eq!(k.keep(&mut store, r, &["2001:4860:14::7".parse().unwrap()], mid, |_| 0), Ok(Outcome::Replaced));
        let r = record(peers[20], &[&at6(20)], None);
        assert_eq!(k.keep(&mut store, r, &[ip6(20)], mid, |_| 0), Ok(Outcome::Replaced));
        // A renewal moves its hour.
        let r = record(peers[0], &[&at6(0)], None);
        assert_eq!(k.keep(&mut store, r, &[ip6(0)], mid, |_| unreachable!()), Ok(Outcome::Renewed));
        let renewed = store.providers(&key).into_iter().find(|r| r.provider == peers[0]).unwrap();
        assert_eq!(renewed.expires, Some(mid + ttl));
        // An hour on, all but the two placed a minute later have expired:
        // the next record clears them from the store.
        let later = now + ttl + Duration::from_secs(1);
        let r = record(PeerId::random(), &[&at6(150)], None);
        assert_eq!(k.keep(&mut store, r, &[ip6(150)], later, |_| unreachable!()), Ok(Outcome::Kept));
        assert_eq!(store.providers(&key).len(), 3);
        // A record with no address kept: refused, nothing stored.
        let r = record(PeerId::random(), &["/dns4/relay.example/tcp/1"], None);
        assert_eq!(k.keep(&mut store, r, &[ip6(151)], later, |_| 0), Err(Refusal::Addresses));
        assert_eq!(store.providers(&key).len(), 3);
        let want = ProviderRecordStats {
            kept: 21,
            renewed: 1,
            replaced: 3,
            evicted: 1,
            expired: 18,
            refused_addresses: 1,
            ..Default::default()
        };
        assert_eq!(*lock(&stats), want);
    }

    /// (S-A) Before any other work: the key, then the peer's budget, two a
    /// minute; a peer a window on has its budget back. Past the most peers
    /// tracked, none a window old, a new peer is refused; a rack tracks as
    /// many as its limiters keep, more than it connects to.
    #[test]
    fn a_peer_s_budget_comes_first() {
        let (mut k, stats) = keeper(false);
        let now = Instant::now();
        let p = PeerId::random();
        assert!(!k.takes(b"/6529/validator/1/0000000000000007/other", p, now));
        assert!(k.takes(KEY, p, now));
        assert!(k.takes(KEY, p, now + Duration::from_secs(1)));
        assert!(!k.takes(KEY, p, now + Duration::from_secs(2)));
        assert!(k.takes(KEY, PeerId::random(), now + Duration::from_secs(2)), "another peer has its own");
        assert!(k.takes(KEY, p, now + provisional::PROVIDER_ADD_WINDOW));
        assert_eq!(provisional::PROVIDER_ADDS_PER_PEER, 2);
        assert_eq!(*lock(&stats), ProviderRecordStats { refused_key: 1, refused_rate: 1, ..Default::default() });
        let (mut k, _) = keeper(false);
        for _ in 0..k.max_peers() {
            assert!(k.takes(KEY, PeerId::random(), now));
        }
        assert!(!k.takes(KEY, PeerId::random(), now + Duration::from_secs(1)));
        assert!(k.takes(KEY, PeerId::random(), now + provisional::PROVIDER_ADD_WINDOW));
        assert_eq!(k.budget.len(), 1);
        // A host that keeps no key.
        let off = Keeper::new(Vec::new(), false, 64, Arc::default());
        assert!(!off.is_on() && off.keys().is_empty());
        // A rack: more than its connection caps, and more than those plus
        // the peers its admission lets in within a window.
        let rack = crate::HostConfig::rack(libp2p::identity::Keypair::generate_ed25519(), Vec::new());
        let caps = rack.max_inbound as usize + provisional::MAX_OUTBOUND_CONNECTIONS as usize;
        let window = provisional::PROVIDER_ADD_WINDOW.as_secs() as usize;
        let admitted = rack.new_inbound_peers_per_sec as usize * window + rack.new_inbound_peer_burst as usize;
        assert!(rack.limiter_peers() >= caps + admitted, "{} for {caps} + {admitted}", rack.limiter_peers());
    }

    /// A peer ID of the most bytes libp2p takes: an identity multihash of a
    /// 42-byte key (44 bytes).
    fn widest_peer() -> PeerId {
        let mh = libp2p::multihash::Multihash::<64>::wrap(0x00, &[7u8; 42]).unwrap();
        PeerId::from_multihash(mh).unwrap()
    }

    fn varint_len(n: usize) -> usize {
        let mut n = n as u64;
        let mut len = 1;
        while n >= 0x80 {
            n >>= 7;
            len += 1;
        }
        len
    }

    /// The bytes of one `Message.Peer` field in a Kademlia answer, as
    /// prost encodes `dht.proto`: its key and length, `id` (field 1), each
    /// of `addrs` (field 2), `connection` (field 3, counted always).
    fn peer_field_len(id: usize, addrs: &[usize]) -> usize {
        let body = 1 + varint_len(id) + id + addrs.iter().map(|a| 1 + varint_len(*a) + a).sum::<usize>() + 2;
        1 + varint_len(body) + body
    }

    /// (e) A GET_PROVIDERS answer at its worst stays under the 16 KiB a
    /// Kademlia message may be: twenty records of two addresses at the byte
    /// limit each, from the widest peer IDs, beside twenty closer peers of
    /// eight addresses each (the most identify gives Kademlia a peer) of up
    /// to 48 bytes, more than any address a rack or Bootstrap announces (an
    /// onion3 address with its port is 39). The records take about a
    /// quarter of it. The closer peers' addresses are bounded only as
    /// identify's are, which this module does not change.
    #[test]
    fn the_worst_answer_fits_a_kademlia_message() {
        const KAD_MAX_MESSAGE: usize = 16 * 1024;
        let id = widest_peer().to_bytes().len();
        assert_eq!(id, 44);
        let ed25519 = libp2p::identity::Keypair::generate_ed25519().public().to_peer_id().to_bytes().len();
        assert!(ed25519 <= id);
        let record = peer_field_len(id, &[provisional::MAX_PROVIDER_ADDR_BYTES; provisional::MAX_PROVIDER_ADDRS]);
        let closer = peer_field_len(id, &[48; provisional::MAX_KAD_ADDRS_PER_PEER]);
        // type (field 1) and clusterLevelRaw (field 10), two bytes each.
        let header = 4;
        let records = provisional::MAX_PROVIDERS_PER_KEY * record;
        let answer = header + records + 20 * closer;
        assert!(answer + varint_len(answer) < KAD_MAX_MESSAGE, "{answer} bytes");
        assert!(records * 3 < KAD_MAX_MESSAGE, "the records take {records} bytes");
        // The old bounds (four addresses of any size) did not: two records
        // of four /dns4/<3,900 characters>/tcp/1 addresses (3,906 bytes
        // each) were over.
        let long = addr(&format!("/dns4/{}/tcp/1", "a".repeat(3_900)));
        assert_eq!(long.len(), 3_906);
        assert!(2 * peer_field_len(id, &[long.len(); 4]) > KAD_MAX_MESSAGE);
        // And the onion3 claim above.
        let onion = addr(&format!("/onion3/{}:4001", "a".repeat(56)));
        assert_eq!(onion.len(), 39);
    }
}
