//! The grants this node wants and lacks, and when it asks peers for them
//! (P53 §8.3, security review H2).
//!
//! A grant is wanted when a vote names it (the vote is held until the grant
//! is here), when a peer's roster lists a key no held grant proves, or when
//! a join's agreed roster names it. Each wanted grant hash has one record.
//! The node asks at once, then again after 20 s, 1, 2, 5, 10 and 30
//! minutes and every hour, peers it has not asked first: a grant can reach
//! peers minutes after the vote that names it. Each wait is rounded up to
//! a multiple of itself, so asks of several wants go out together and no
//! wait runs past twice its length.
//!
//! A vote's digest does not cover its grant hash, so a real vote with a
//! made-up hash still verifies. What bounds the asking:
//! - A want is *verified* when a held grant proves the vote's key (and the
//!   vote's signature verified with it), or a join's agreed roster names it.
//!   At most [`Cfg::hashes_per_key`] distinct hashes per key and cycle; at
//!   most [`Cfg::max_tries`] asks each.
//! - Any other want (a vote of a key no held grant proves, a peer roster's
//!   entry) counts against its relaying peer: at most
//!   [`Cfg::unknown_per_peer`] per peer and cycle, [`Cfg::max_tries_unverified`]
//!   asks each, after waits of 5 and 30 minutes. Its relaying peer is asked first;
//!   wanted again by another unverified reason, it gains nothing.
//! - At most [`Cfg::max_wants`] unverified wants at once. When they are
//!   all held, a new one takes the place of the oldest want of the peer
//!   that holds the most, if that peer holds more than the new one's peer:
//!   peers that fill the book with made-up grants push out their own wants
//!   first, not a real vote's.
//! - A want whose asks are used up, or whose time is past, ends; its hash
//!   is not wanted again for that cycle (an unverified one's only by an
//!   unverified reason). A join's want lasts [`Cfg::join_for`]. A refusal
//!   is logged once per cycle and kind, and keeps nothing.
//! - An answer whose grant's wallet has no TDH in this node's weights
//!   doesn't use up an ask: the want waits for new weights.
//!
//! Pure: [`step`] reads no clock and does no I/O. `crate::grantsync` is its
//! shell. Hashes, keys and peers are strings (`0x` hex; a peer's
//! `PeerRef`), as in the shared vector format.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The machine's name in the transition log and the illegal-move report.
pub const MACHINE: &str = "grantfetch";

/// The bounds and the retry schedule.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// Distinct grant hashes wanted per key and cycle, for votes whose key
    /// a held grant proves: a replayed vote names any hashes it likes.
    pub hashes_per_key: u32,
    /// Unverified wants per relaying peer and cycle.
    pub unknown_per_peer: u32,
    /// Unverified wants held at once.
    pub max_wants: u32,
    /// Asks of one verified want (a join's: no limit).
    pub max_tries: u32,
    /// Asks of one unverified want.
    pub max_tries_unverified: u32,
    /// Seconds before the next ask, after the first, second, … ask; the
    /// last repeats.
    pub backoff: Vec<u64>,
    /// The same for an unverified want: its few asks spread over about an
    /// hour, so a grant that reaches peers minutes after the vote is still
    /// found.
    #[serde(default = "backoff_unverified")]
    pub backoff_unverified: Vec<u64>,
    /// Peers asked per ask; relayers take at most all but one.
    pub peers_per_ask: u32,
    /// Hashes in one request (`node_api::sync::GRANTS_MAX`).
    pub hashes_per_request: u32,
    /// Seconds a join's want lasts: a grant no peer brings in a week is
    /// not asked for every hour for good.
    #[serde(default = "join_for")]
    pub join_for: u64,
}

fn backoff_unverified() -> Vec<u64> {
    vec![300, 1800]
}

fn join_for() -> u64 {
    7 * 86_400
}

/// `next_at` of a want that waits for new weights.
pub const WAIT_WEIGHTS: u64 = u64::MAX;

impl Default for Cfg {
    fn default() -> Self {
        Cfg {
            hashes_per_key: 2,
            unknown_per_peer: 64,
            max_wants: 256,
            max_tries: 12,
            max_tries_unverified: 3,
            backoff: vec![20, 60, 120, 300, 600, 1800, 3600],
            backoff_unverified: backoff_unverified(),
            peers_per_ask: 3,
            hashes_per_request: node_api::sync::GRANTS_MAX as u32,
            join_for: join_for(),
        }
    }
}

/// Why a grant is wanted.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Why {
    /// A vote of `key_id` for `cycle` names it; the vote is held.
    Vote { key_id: String, cycle: u32 },
    /// A peer's roster of `cycle` lists a key no held grant proves.
    Roster { cycle: u32 },
    /// The join's agreed roster names it.
    Join,
}

/// Why an answer did not bring a wanted grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Miss {
    /// The answer did not hold it.
    NotHeld,
    /// This node can't check its reference block yet.
    BlockNotCheckable,
    /// Its wallet holds no TDH in this node's latest weights.
    NoWeights,
    /// Its wallet's new grants for the day are used (P53 §8.2 [E]).
    WalletCap,
    /// A signature, a possession proof or the reference block fails.
    Invalid,
    /// The request failed.
    NoAnswer,
    /// Its reference block is not on this node's chain as it sees it. Every
    /// copy names the same block, so the peer is not to blame.
    NotCanonical,
}

/// One wanted grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Want {
    pub why: BTreeSet<Why>,
    /// A held grant proves a vote's key, or a join wants it.
    pub verified: bool,
    /// When it was first wanted.
    pub since: u64,
    /// Asks so far (since its latest new cycle).
    pub tries: u32,
    /// The next ask is due at this time.
    pub next_at: u64,
    pub last_miss: Option<Miss>,
    /// Peers that relayed a vote naming it (they judged the vote, so they
    /// held the grant): asked first, until one answers without it. At
    /// most four; one for an unverified want.
    pub relayers: BTreeSet<String>,
    /// Peers asked.
    pub asked: BTreeSet<String>,
    /// Peers whose answer held it invalid: not asked again.
    pub refused_by: BTreeSet<String>,
    /// The want ends here.
    pub until: Option<u64>,
    /// The reasons already logged, so each is logged once.
    pub logged: BTreeSet<Miss>,
    /// An unverified want's peer: the one that relayed its vote or sent its
    /// roster, against whose bound it counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// Which bound refused a want.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Refusal {
    /// The key named other unknown grants this cycle already.
    PerKey,
    /// The relaying peer brought too many unverified wants this cycle.
    PerPeer,
    /// Too many unverified wants are held, and no peer holds more of them
    /// than this one's.
    Full,
    /// An unverified want gave way to a new one: its peer held the most
    /// wants of a full book.
    Displaced,
}

/// Every wanted grant, and what the bounds have counted.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    pub wants: BTreeMap<String, Want>,
    /// Per cycle, per key: the distinct hashes wanted for its verified
    /// votes.
    pub per_key: BTreeMap<u32, BTreeMap<String, BTreeSet<String>>>,
    /// Per cycle, per relaying peer: unverified wants it brought.
    pub per_peer: BTreeMap<u32, BTreeMap<String, u32>>,
    /// Per cycle: hashes whose verified want ended. Not wanted again that
    /// cycle.
    pub dropped: BTreeMap<u32, BTreeSet<String>>,
    /// Per cycle: the refusals logged, one line per kind.
    pub refusals: BTreeMap<u32, BTreeSet<Refusal>>,
    /// Per cycle: hashes whose unverified want ended. An unverified reason
    /// for them is passed over; a verified one is still wanted.
    #[serde(default)]
    pub spent: BTreeMap<u32, BTreeSet<String>>,
    /// The cycle of the weights this node checks a grant's wallet by, as
    /// at the last tick. New weights make every want that waits for them
    /// due at once: a wallet that joined its account since the weights
    /// before has TDH in the new ones.
    #[serde(default)]
    pub weights_day: Option<u32>,
}

/// What the machine is told.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A grant is wanted. `from` relayed the vote or the roster; `key_known`:
    /// a held grant proves the vote's key and its signature verified with
    /// it. `until`: the want ends then (a vote's receipt and a day; a
    /// roster's cycle frozen); a join's ends [`Cfg::join_for`] from now.
    Want { hash: String, why: Why, from: Option<String>, key_known: bool, until: Option<u64> },
    /// A peer's answer to an ask: the wanted hashes it brought (kept) and
    /// why the others did not come.
    Answer { peer: String, held: Vec<String>, missed: Vec<(String, Miss)> },
    /// The book holds it now, by whatever route.
    Held { hash: String },
    /// A pass: ask what is due. `weights`: the cycle of the latest weights
    /// this node checks a grant's wallet by (`None`: none yet; a join's
    /// wants wait for them). `peers`: those connected, in the order to try
    /// them.
    Tick { weights: Option<u32>, peers: Vec<String> },
    /// Cycles before `floor` are gone.
    Prune { floor: u32 },
}

/// A log line: one per want, reason and answer, never one per retry.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Line {
    /// A vote whose key a held grant proves is held for a grant this node
    /// doesn't hold.
    VoteHeld { hash: String, key_id: String, cycle: u32 },
    /// An answer didn't bring these, for this reason (each hash's first
    /// time); the next ask is in `retry_in` seconds (`None`: no more asks,
    /// or for `NoWeights`, none before new weights).
    Missed { hashes: Vec<String>, miss: Miss, retry_in: Option<u64> },
    /// Not found in time, or its asks are used up: these wants end.
    Ended { hashes: Vec<String> },
    /// Not wanted: a bound is reached. Once per cycle and kind.
    Refused { hash: String, cycle: u32, why: Refusal },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Ask `peer` for `hashes` (`GrantQuery::ByHash`).
    Ask {
        peer: String,
        hashes: Vec<String>,
    },
    Log(Line),
    /// Never produced: no event is out of place in any state (answers and
    /// `Held` for hashes no longer wanted are ignored). Kept for the shared
    /// shape.
    Illegal {
        from: String,
        event: String,
    },
}

/// One wanted grant as the status shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WantView {
    pub grant: String,
    /// `VOTE`, `ROSTER` or `JOIN` (a vote's first, then a join's).
    pub why: String,
    pub since_unix: u64,
    pub tries: u32,
    /// `NOT_HELD`, `BLOCK_NOT_CHECKABLE`, `NO_WEIGHTS`, `WALLET_CAP`,
    /// `INVALID`, `NO_ANSWER`, `NOT_CANONICAL`.
    pub last_miss: Option<String>,
}

/// What a restart keeps: a join's wants and when each began. A held vote
/// is not kept across a restart, so neither is its want.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    pub join: BTreeMap<String, u64>,
}

fn has_join(w: &Want) -> bool {
    w.why.contains(&Why::Join)
}

/// The cycle a reason belongs to; none for a join's.
fn cycle_of(why: &Why) -> Option<u32> {
    match why {
        Why::Vote { cycle, .. } | Why::Roster { cycle } => Some(*cycle),
        Why::Join => None,
    }
}

/// The cycles a want serves; empty for a join's.
fn cycles(w: &Want) -> impl Iterator<Item = u32> + '_ {
    w.why.iter().filter_map(cycle_of)
}

/// Asks a want may have; `None`: no limit (a join's).
fn tries_left(cfg: &Cfg, w: &Want) -> Option<u32> {
    if has_join(w) {
        None
    } else if w.verified {
        Some(cfg.max_tries.saturating_sub(w.tries))
    } else {
        Some(cfg.max_tries_unverified.saturating_sub(w.tries))
    }
}

/// When the next ask is due after the `tries`-th: its wait, rounded up to
/// a multiple of the wait, so wants made at different times fall due
/// together once they wait as long, and go out in one request per peer.
fn next_due(cfg: &Cfg, verified: bool, tries: u32, now: u64) -> u64 {
    let i = (tries.max(1) - 1) as usize;
    let waits = if verified { &cfg.backoff } else { &cfg.backoff_unverified };
    let wait = waits.get(i).or(waits.last()).copied().unwrap_or(600).max(1);
    now.saturating_add(wait).div_ceil(wait).saturating_mul(wait)
}

/// One event. Pure.
pub fn step(cfg: &Cfg, mut s: State, e: Event, now: u64) -> (State, Vec<Effect>) {
    let mut fx = Vec::new();
    match e {
        Event::Want { hash, why, from, key_known, until } => {
            want(cfg, &mut s, &mut fx, Asked { hash, why, from, key_known, until }, now)
        }
        Event::Answer { peer, held, missed } => answer(cfg, &mut s, &mut fx, &peer, held, missed, now),
        Event::Held { hash } => {
            s.wants.remove(&hash);
        }
        Event::Tick { weights, peers } => tick(cfg, &mut s, &mut fx, weights, &peers, now),
        Event::Prune { floor } => {
            s.per_key = s.per_key.split_off(&floor);
            s.per_peer = s.per_peer.split_off(&floor);
            s.dropped = s.dropped.split_off(&floor);
            s.refusals = s.refusals.split_off(&floor);
            s.spent = s.spent.split_off(&floor);
            s.wants.retain(|_, w| has_join(w) || cycles(w).any(|c| c >= floor));
        }
    }
    (s, fx)
}

/// [`Event::Want`]'s fields.
struct Asked {
    hash: String,
    why: Why,
    from: Option<String>,
    key_known: bool,
    until: Option<u64>,
}

fn want(cfg: &Cfg, s: &mut State, fx: &mut Vec<Effect>, a: Asked, now: u64) {
    let Asked { hash, why, from, key_known, until } = a;
    let verified = match why {
        Why::Join => true,
        Why::Vote { .. } => key_known,
        Why::Roster { .. } => false,
    };
    let until = if why == Why::Join { Some(now.saturating_add(cfg.join_for)) } else { until };
    // A hash whose verified want ended is not wanted again that cycle, by
    // any reason (a live want of another cycle doesn't reopen it).
    if let Some(c) = cycle_of(&why) {
        if s.dropped.get(&c).is_some_and(|d| d.contains(&hash)) {
            return;
        }
    }
    if s.wants.contains_key(&hash) {
        // Wanted already. An unverified reason adds nothing; a verified
        // one counts against its key like a new want, names its relayer,
        // and a cycle new to the want starts its asks again.
        if !verified {
            return;
        }
        if let Why::Vote { key_id, cycle } = &why {
            let room = s.per_key.get(cycle).and_then(|m| m.get(key_id));
            if room.is_some_and(|r| !r.contains(&hash) && r.len() >= cfg.hashes_per_key as usize) {
                return;
            }
            s.per_key.entry(*cycle).or_default().entry(key_id.clone()).or_default().insert(hash.clone());
        }
        let w = s.wants.get_mut(&hash).expect("checked above");
        let new_cycle = cycle_of(&why).is_some_and(|c| !cycles(w).any(|d| d == c));
        if new_cycle {
            w.tries = 0;
            w.next_at = now;
        }
        if let (Some(p), Why::Vote { .. }) = (&from, &why) {
            if w.relayers.len() < 4 {
                w.relayers.insert(p.clone());
            }
        }
        w.until = match (w.until, until) {
            (Some(a), Some(b)) => Some(a.max(b)),
            _ => None,
        };
        w.verified = true;
        w.owner = None;
        w.why.insert(why);
        return;
    }
    let cycle = cycle_of(&why);
    if let Some(c) = cycle {
        if !verified && s.spent.get(&c).is_some_and(|d| d.contains(&hash)) {
            return;
        }
    }
    let peer = from.clone().unwrap_or_default();
    let refusal = match (&why, verified) {
        (Why::Vote { key_id, cycle }, true) => {
            // A hash its key counts already (its want ended when the grant
            // came) takes no new place.
            let room = s.per_key.get(cycle).and_then(|m| m.get(key_id));
            room.is_some_and(|r| !r.contains(&hash) && r.len() >= cfg.hashes_per_key as usize)
                .then_some(Refusal::PerKey)
        }
        (Why::Join, _) => None,
        (_, _) => {
            let c = cycle.unwrap_or_default();
            let n = s.per_peer.get(&c).and_then(|m| m.get(&peer)).copied().unwrap_or(0);
            (n >= cfg.unknown_per_peer).then_some(Refusal::PerPeer)
        }
    };
    // The bound on all wants holds unverified ones only: verified ones are
    // bounded per key and cycle already, and a full book must not stop a
    // real vote's ask.
    let counted = s.wants.values().filter(|w| !w.verified).count();
    let refusal = match refusal {
        None if !verified && counted >= cfg.max_wants as usize => match displace(s, &peer) {
            Some(gone) => {
                let c = cycle.unwrap_or_default();
                if s.refusals.entry(c).or_default().insert(Refusal::Displaced) {
                    fx.push(Effect::Log(Line::Refused { hash: gone, cycle: c, why: Refusal::Displaced }));
                }
                None
            }
            None => Some(Refusal::Full),
        },
        r => r,
    };
    if let Some(r) = refusal {
        let c = cycle.unwrap_or_default();
        if s.refusals.entry(c).or_default().insert(r) {
            fx.push(Effect::Log(Line::Refused { hash, cycle: c, why: r }));
        }
        return;
    }
    let mut relayers = BTreeSet::new();
    let owner = (!verified).then(|| peer.clone());
    match (&why, verified) {
        (Why::Vote { key_id, cycle }, true) => {
            s.per_key.entry(*cycle).or_default().entry(key_id.clone()).or_default().insert(hash.clone());
            if let Some(p) = &from {
                relayers.insert(p.clone());
            }
            fx.push(Effect::Log(Line::VoteHeld { hash: hash.clone(), key_id: key_id.clone(), cycle: *cycle }));
        }
        (Why::Join, _) => {}
        (_, _) => {
            // The relaying peer judged no vote it couldn't check, so for a
            // vote it held the grant: it is asked first too.
            if let (Some(p), Why::Vote { .. }) = (&from, &why) {
                relayers.insert(p.clone());
            }
            let c = cycle.unwrap_or_default();
            *s.per_peer.entry(c).or_default().entry(peer).or_default() += 1;
        }
    }
    let w = Want {
        why: BTreeSet::from([why]),
        verified,
        since: now,
        tries: 0,
        next_at: now,
        last_miss: None,
        relayers,
        asked: BTreeSet::new(),
        refused_by: BTreeSet::new(),
        until,
        logged: BTreeSet::new(),
        owner,
    };
    s.wants.insert(hash, w);
}

/// A full book: the oldest unverified want of the peer that holds the most
/// leaves, if that peer holds more than `peer` does. Its hash, if one left.
/// (It is not spent: wanted again, it may come back.)
fn displace(s: &mut State, peer: &str) -> Option<String> {
    let mut held: BTreeMap<&str, usize> = BTreeMap::new();
    for w in s.wants.values().filter(|w| !w.verified) {
        *held.entry(w.owner.as_deref().unwrap_or_default()).or_default() += 1;
    }
    let mine = held.get(peer).copied().unwrap_or(0);
    // The most; of equals, the first by name.
    let (top, n) = held.iter().max_by_key(|(p, n)| (**n, std::cmp::Reverse(**p)))?;
    if *n <= mine {
        return None;
    }
    let top = top.to_string();
    let gone = s
        .wants
        .iter()
        .filter(|(_, w)| !w.verified && w.owner.as_deref().unwrap_or_default() == top)
        .min_by_key(|(h, w)| (w.since, *h))
        .map(|(h, _)| h.clone())?;
    s.wants.remove(&gone);
    Some(gone)
}

fn answer(
    cfg: &Cfg,
    s: &mut State,
    fx: &mut Vec<Effect>,
    peer: &str,
    held: Vec<String>,
    missed: Vec<(String, Miss)>,
    now: u64,
) {
    for h in held {
        s.wants.remove(&h);
    }
    // Per reason: the hashes logged for it the first time, and the soonest
    // next ask among them.
    let mut lines: BTreeMap<Miss, (Vec<String>, Option<u64>)> = BTreeMap::new();
    for (h, miss) in missed {
        let Some(w) = s.wants.get_mut(&h) else { continue };
        w.last_miss = Some(miss);
        match miss {
            Miss::Invalid => {
                w.refused_by.insert(peer.to_string());
                w.relayers.remove(peer);
            }
            // A relayer that answers without it goes back in line.
            Miss::NotHeld | Miss::NoAnswer => {
                w.relayers.remove(peer);
            }
            // The grant is here, but this node's weights give its wallet no
            // TDH: no peer's answer changes that before new weights. The
            // ask is given back once (the first such answer to it), and the
            // want waits.
            Miss::NoWeights if w.next_at != WAIT_WEIGHTS => {
                w.tries = w.tries.saturating_sub(1);
                w.next_at = WAIT_WEIGHTS;
            }
            _ => {}
        }
        if w.logged.insert(miss) {
            let left = tries_left(cfg, w).is_none_or(|n| n > 0) && w.next_at != WAIT_WEIGHTS;
            let line = lines.entry(miss).or_default();
            line.0.push(h.clone());
            if left {
                let r = w.next_at.saturating_sub(now);
                line.1 = Some(line.1.map_or(r, |x| x.min(r)));
            }
        }
    }
    for (miss, (hashes, retry_in)) in lines {
        fx.push(Effect::Log(Line::Missed { hashes, miss, retry_in }));
    }
}

fn tick(cfg: &Cfg, s: &mut State, fx: &mut Vec<Effect>, weights_day: Option<u32>, peers: &[String], now: u64) {
    if weights_day != s.weights_day {
        s.weights_day = weights_day;
        for w in s.wants.values_mut().filter(|w| w.next_at == WAIT_WEIGHTS) {
            w.next_at = now;
        }
    }
    let weights = weights_day.is_some();
    let connected: BTreeSet<&String> = peers.iter().collect();
    let mut ended = Vec::new();
    let mut asks: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let n = cfg.peers_per_ask.max(1) as usize;
    for (hash, w) in s.wants.iter_mut() {
        // Past its time, or due with its asks used up: it ends.
        let spent = tries_left(cfg, w) == Some(0) && now >= w.next_at;
        if w.until.is_some_and(|u| now >= u) || spent {
            ended.push(hash.clone());
            continue;
        }
        let only_join = w.why.iter().all(|y| *y == Why::Join);
        if (only_join && !weights) || now < w.next_at {
            continue;
        }
        // Relayers first (all but one place), then peers not asked yet, in
        // the order given, then those asked before, in turn: a peer that
        // lacked it then may hold it now.
        let open = |p: &String| connected.contains(p) && !w.refused_by.contains(p);
        let mut chosen: Vec<String> = w.relayers.iter().filter(|p| open(p)).take(n - 1).cloned().collect();
        let fresh: Vec<String> = peers
            .iter()
            .filter(|p| !w.asked.contains(*p) && !w.relayers.contains(*p) && !chosen.contains(p) && open(p))
            .take(n.saturating_sub(chosen.len()))
            .cloned()
            .collect();
        chosen.extend(fresh);
        let again: Vec<String> = w.asked.iter().filter(|p| !chosen.contains(p) && open(p)).cloned().collect();
        for i in 0..again.len() {
            if chosen.len() >= n {
                break;
            }
            chosen.push(again[(w.tries as usize + i) % again.len()].clone());
        }
        if chosen.is_empty() {
            continue;
        }
        w.tries += 1;
        w.next_at = next_due(cfg, w.verified || has_join(w), w.tries, now);
        for p in chosen {
            w.asked.insert(p.clone());
            asks.entry(p).or_default().push(hash.clone());
        }
    }
    if !ended.is_empty() {
        for hash in &ended {
            // Only a verified want's end keeps the hash from being wanted
            // again that cycle: an unverified one (a made-up key, a peer's
            // roster) must not stop a real vote's ask later.
            if let Some(w) = s.wants.remove(hash) {
                let into = if w.verified { &mut s.dropped } else { &mut s.spent };
                for c in cycles(&w) {
                    into.entry(c).or_default().insert(hash.clone());
                }
            }
        }
        fx.push(Effect::Log(Line::Ended { hashes: ended }));
    }
    for (peer, hashes) in asks {
        for chunk in hashes.chunks(cfg.hashes_per_request.max(1) as usize) {
            fx.push(Effect::Ask { peer: peer.clone(), hashes: chunk.to_vec() });
        }
    }
}

fn miss_code(m: Miss) -> &'static str {
    match m {
        Miss::NotHeld => "NOT_HELD",
        Miss::BlockNotCheckable => "BLOCK_NOT_CHECKABLE",
        Miss::NoWeights => "NO_WEIGHTS",
        Miss::WalletCap => "WALLET_CAP",
        Miss::Invalid => "INVALID",
        Miss::NoAnswer => "NO_ANSWER",
        Miss::NotCanonical => "NOT_CANONICAL",
    }
}

/// Whether `hash` is wanted by a verified reason for `cycle`, or its
/// verified want ended for `cycle`: the shell need not check a held vote's
/// signature again to want it. (A hash wanted only unverified is not
/// tracked: a vote whose key a held grant proves makes it verified. One
/// wanted for another cycle is not either: a new cycle starts its asks
/// again.)
pub fn tracks(s: &State, hash: &str, cycle: u32) -> bool {
    s.wants.get(hash).is_some_and(|w| w.verified && cycles(w).any(|c| c == cycle))
        || s.dropped.get(&cycle).is_some_and(|d| d.contains(hash))
}

/// Whether the machine has `hash` in hand for `cycle` in any way: wanted,
/// spent or dropped. An unverified vote naming it adds nothing then, so the
/// shell need not tell the machine again.
pub fn holds(s: &State, hash: &str, cycle: u32) -> bool {
    s.wants.contains_key(hash)
        || s.spent.get(&cycle).is_some_and(|d| d.contains(hash))
        || s.dropped.get(&cycle).is_some_and(|d| d.contains(hash))
}

/// Whether a verified vote of `key_id` for `cycle` naming `hash` would be
/// wanted: the shell checks a held vote's signature (a BLS verification)
/// only then, so votes past the bounds cost nothing on later passes.
pub fn admits(cfg: &Cfg, s: &State, hash: &str, key_id: &str, cycle: u32) -> bool {
    if s.dropped.get(&cycle).is_some_and(|d| d.contains(hash)) {
        return false;
    }
    // Wanted already or not, a verified vote adds its key's reason only
    // within its key's bound, as `step` does.
    let room = s.per_key.get(&cycle).and_then(|m| m.get(key_id));
    !room.is_some_and(|r| !r.contains(hash) && r.len() >= cfg.hashes_per_key as usize)
}

/// Every wanted grant, by hash.
pub fn view(s: &State) -> Vec<WantView> {
    s.wants
        .iter()
        .map(|(h, w)| WantView {
            grant: h.clone(),
            why: if w.why.iter().any(|y| matches!(y, Why::Vote { .. })) {
                "VOTE"
            } else if has_join(w) {
                "JOIN"
            } else {
                "ROSTER"
            }
            .into(),
            since_unix: w.since,
            tries: w.tries,
            last_miss: w.last_miss.map(|m| miss_code(m).into()),
        })
        .collect()
}

/// What a restart keeps.
pub fn persist(s: &State) -> Saved {
    Saved { join: s.wants.iter().filter(|(_, w)| has_join(w)).map(|(h, w)| (h.clone(), w.since)).collect() }
}

/// The state after a restart: a join's wants, asked again at once, each
/// until [`Cfg::join_for`] after it began.
pub fn restore(cfg: &Cfg, saved: Saved) -> State {
    let wants = saved
        .join
        .into_iter()
        .map(|(h, since)| {
            let w = Want {
                why: BTreeSet::from([Why::Join]),
                verified: true,
                since,
                tries: 0,
                next_at: 0,
                last_miss: None,
                relayers: BTreeSet::new(),
                asked: BTreeSet::new(),
                refused_by: BTreeSet::new(),
                until: Some(since.saturating_add(cfg.join_for)),
                logged: BTreeSet::new(),
                owner: None,
            };
            (h, w)
        })
        .collect();
    State { wants, ..State::default() }
}

#[cfg(test)]
mod tests;
