//! The host's table of connections ([`PeerTable`]): the one record of
//! which peers are connected, and how each dial the node asked for ended.
//!
//! A peer counts as connected once one of its connections has identified
//! on this network (identify's protocol version names the network). A
//! connection a Bootstrap refuses at one of its limits is established and
//! then closed by the other side, before any identify: it never makes a
//! peer, and the dial that opened it ends as
//! [`Outcome::ClosedBeforeIdentify`]. A peer that identifies on another
//! network is disconnected. A connection that has not identified within
//! [`Cfg::identify_within`] is closed.
//!
//! The host publishes the table's [`View`] on a watch channel at every
//! change: a state, not a stream of events, so a reader that falls behind
//! still sees what is connected now. The node's copy of "connected" is
//! made from it.
//!
//! [`step`] is pure: `P` and `C` stand for a peer ID and a connection ID,
//! times are milliseconds on the host's own monotonic clock.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Debug;
use std::time::Duration;

/// How long a connection may go without identify before it is closed.
pub const IDENTIFY_WITHIN: Duration = Duration::from_secs(60);

/// The machine's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cfg {
    /// How long a connection may go without identify (ms).
    pub identify_within: u64,
}

impl Default for Cfg {
    fn default() -> Self {
        Self { identify_within: IDENTIFY_WITHIN.as_millis() as u64 }
    }
}

/// Why a dial failed before a connection was established.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FailKind {
    /// An onion service's descriptor or introduction could not be had.
    NotFound,
    /// No answer in time.
    Timeout,
    /// Refused or unreachable.
    Unreachable,
    /// This node's own limits refused the dial.
    Denied,
    /// Anything else.
    Other,
}

impl FailKind {
    /// The kind of a dial error, from its words (libp2p and Arti name the
    /// cause only in them).
    pub fn of_words(words: &str) -> Self {
        let w = words.to_ascii_lowercase();
        if w.contains("hidden service") || w.contains("onion service") || w.contains("descriptor") {
            FailKind::NotFound
        } else if w.contains("timed out") || w.contains("timeout") {
            FailKind::Timeout
        } else if w.contains("denied") {
            FailKind::Denied
        } else if w.contains("refused") || w.contains("unreachable") || w.contains("reset") {
            FailKind::Unreachable
        } else {
            FailKind::Other
        }
    }

    /// The kind in words, for the log.
    pub fn as_str(self) -> &'static str {
        match self {
            FailKind::NotFound => "its onion service could not be found",
            FailKind::Timeout => "no answer in time",
            FailKind::Unreachable => "refused or unreachable",
            FailKind::Denied => "refused by this node's own limits",
            FailKind::Other => "failed",
        }
    }
}

/// How a dial the node asked for ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Outcome {
    /// Its connection identified on this network.
    Identified,
    /// Its connection closed before identify: the other side refused it
    /// (full, limited or blocked there), or it broke at once.
    ClosedBeforeIdentify,
    /// The peer is on another network.
    OtherNetwork,
    /// No connection.
    Failed(FailKind),
}

/// One connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Conn {
    /// Opened by the other side.
    pub inbound: bool,
    /// When it was established.
    pub since: u64,
    /// It identified on this network.
    pub identified: bool,
    /// A dial the node asked for opened it, and has no outcome yet.
    pub dial: bool,
    /// Its close was asked for.
    pub closing: bool,
}

/// A peer's connections.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry<C: Ord> {
    /// Its connections.
    pub conns: BTreeMap<C, Conn>,
    /// The table's count of `Up`s when this peer last came up: a peer that
    /// went and came back between two reads of the view has a new one.
    pub up_seq: u64,
}

impl<C: Ord> Default for Entry<C> {
    fn default() -> Self {
        Self { conns: BTreeMap::new(), up_seq: 0 }
    }
}

impl<C: Ord> Entry<C> {
    /// Whether one of its connections identified on this network and is
    /// not being closed.
    pub fn up(&self) -> bool {
        self.conns.values().any(|c| c.identified && !c.closing)
    }
}

/// The table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerTable<P: Ord, C: Ord> {
    /// Every peer with a connection.
    pub peers: BTreeMap<P, Entry<C>>,
    /// Dials the node asked for, not established yet: connection → peer.
    pub dialing: BTreeMap<C, P>,
    /// Changes so far.
    pub version: u64,
    /// `Up`s so far.
    pub ups: u64,
}

impl<P: Ord, C: Ord> Default for PeerTable<P, C> {
    fn default() -> Self {
        Self { peers: BTreeMap::new(), dialing: BTreeMap::new(), version: 0, ups: 0 }
    }
}

/// What the host saw.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event<P, C> {
    /// A dial the node asked for started (its connection ID is known
    /// before it opens).
    Dialing {
        /// The peer.
        peer: P,
        /// The connection the dial opens.
        conn: C,
    },
    /// A dial failed before its connection was established.
    DialFailed {
        /// The connection the dial would have opened.
        conn: C,
        /// Why.
        kind: FailKind,
    },
    /// A connection was established.
    Established {
        /// The peer.
        peer: P,
        /// The connection.
        conn: C,
        /// Opened by the other side.
        inbound: bool,
    },
    /// A connection closed.
    Closed {
        /// The peer.
        peer: P,
        /// The connection.
        conn: C,
    },
    /// Identify arrived on a connection.
    Identified {
        /// The peer.
        peer: P,
        /// The connection.
        conn: C,
        /// Its protocol version is this network's.
        same_network: bool,
    },
    /// Every second or so.
    Tick,
    /// Close every connection of a peer (it did not answer a check after a
    /// long sleep): its dials end as closed here, not refused.
    ClosePeer {
        /// The peer.
        peer: P,
    },
}

/// What the host does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect<P, C> {
    /// The peer is connected now.
    Up(P),
    /// The peer is no longer connected.
    Down(P),
    /// Close this connection (no identify in time, or [`Event::ClosePeer`]).
    Close(C),
    /// Close every connection of this peer (another network).
    Disconnect(P),
    /// A dial the node asked for ended.
    Result {
        /// The connection it opened, or would have.
        conn: C,
        /// The peer.
        peer: P,
        /// How it ended.
        outcome: Outcome,
    },
    /// An event this table has no row for: the table is unchanged.
    Illegal {
        /// The state, by name.
        from: String,
        /// The event, by name.
        event: String,
    },
}

/// What the table says, for the node: the connected peers and the
/// connections by direction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct View<P: Ord> {
    /// [`PeerTable::version`] when it was made.
    pub version: u64,
    /// Peers with a connection identified on this network.
    pub up: BTreeSet<P>,
    /// Each of them with the count of `Up`s when it came up: a peer that
    /// left and came back between two reads shows a new one.
    pub up_seq: BTreeMap<P, u64>,
    /// Connections opened by other nodes.
    pub inbound: u32,
    /// Connections this node opened.
    pub outbound: u32,
    /// The table's illegal moves so far (the host sets it); the node
    /// reports each new one.
    pub illegal: u64,
    /// The last of them, at most [`ILLEGAL_KEPT`], oldest first: the state
    /// and the event, by name.
    pub recent_illegal: Vec<(String, String)>,
}

/// How many of the table's last illegal moves its view carries by name.
pub const ILLEGAL_KEPT: usize = 16;

impl<P: Ord> Default for View<P> {
    fn default() -> Self {
        Self {
            version: 0,
            up: BTreeSet::new(),
            up_seq: BTreeMap::new(),
            inbound: 0,
            outbound: 0,
            illegal: 0,
            recent_illegal: Vec::new(),
        }
    }
}

/// The view of `t`.
pub fn view<P: Ord + Copy, C: Ord>(t: &PeerTable<P, C>) -> View<P> {
    let mut v = View { version: t.version, ..View::default() };
    for (p, e) in &t.peers {
        if e.up() {
            v.up.insert(*p);
            v.up_seq.insert(*p, e.up_seq);
        }
        for c in e.conns.values() {
            if c.inbound {
                v.inbound += 1;
            } else {
                v.outbound += 1;
            }
        }
    }
    v
}

fn illegal<P: Debug, C: Debug>(what: &str, e: &Event<P, C>) -> Effect<P, C> {
    Effect::Illegal { from: what.to_string(), event: format!("{e:?}") }
}

/// One step of the table: `event` at `now`.
pub fn step<P: Ord + Copy + Debug, C: Ord + Copy + Debug>(
    cfg: &Cfg,
    mut t: PeerTable<P, C>,
    event: Event<P, C>,
    now: u64,
) -> (PeerTable<P, C>, Vec<Effect<P, C>>) {
    let mut fx = Vec::new();
    let known = |t: &PeerTable<P, C>, conn: &C| {
        t.dialing.contains_key(conn) || t.peers.values().any(|e| e.conns.contains_key(conn))
    };
    match event {
        Event::Dialing { peer, conn } => {
            if known(&t, &conn) {
                fx.push(illegal("a known connection", &event));
                return (t, fx);
            }
            t.dialing.insert(conn, peer);
        }
        Event::DialFailed { conn, kind } => {
            // Dials the node did not ask for (Kademlia's, gossipsub's) end
            // here too, untracked.
            if let Some(peer) = t.dialing.remove(&conn) {
                fx.push(Effect::Result { conn, peer, outcome: Outcome::Failed(kind) });
            }
        }
        Event::Established { peer, conn, inbound } => {
            if t.peers.values().any(|e| e.conns.contains_key(&conn)) {
                fx.push(illegal("an established connection", &event));
                return (t, fx);
            }
            let dial = t.dialing.remove(&conn).is_some();
            let c = Conn { inbound, since: now, identified: false, dial, closing: false };
            t.peers.entry(peer).or_default().conns.insert(conn, c);
            t.version += 1;
        }
        Event::Identified { peer, conn, same_network } => {
            let Some(e) = t.peers.get_mut(&peer) else { return (t, fx) };
            if e.conns.get(&conn).is_none_or(|c| c.closing) {
                // Identify for a connection closed since, or being closed:
                // nothing to do.
                return (t, fx);
            }
            if !same_network {
                let was_up = e.up();
                for (id, c) in &mut e.conns {
                    if std::mem::take(&mut c.dial) {
                        fx.push(Effect::Result { conn: *id, peer, outcome: Outcome::OtherNetwork });
                    }
                    c.closing = true;
                }
                fx.push(Effect::Disconnect(peer));
                if was_up {
                    fx.push(Effect::Down(peer));
                    t.version += 1;
                }
                return (t, fx);
            }
            let was_up = e.up();
            let c = e.conns.get_mut(&conn).expect("checked above");
            if std::mem::take(&mut c.dial) {
                fx.push(Effect::Result { conn, peer, outcome: Outcome::Identified });
            }
            if !c.identified {
                c.identified = true;
                if !was_up {
                    t.ups += 1;
                    e.up_seq = t.ups;
                    fx.push(Effect::Up(peer));
                }
                t.version += 1;
            }
        }
        Event::Closed { peer, conn } => {
            let Some(e) = t.peers.get_mut(&peer) else {
                fx.push(illegal("no connection of the peer", &event));
                return (t, fx);
            };
            let was_up = e.up();
            let Some(c) = e.conns.remove(&conn) else {
                fx.push(illegal("no such connection", &event));
                return (t, fx);
            };
            if c.dial {
                // Closed here (no identify in time, or every connection
                // closed after a sleep): no answer in time. Else the other
                // side closed it as it opened.
                let outcome =
                    if c.closing { Outcome::Failed(FailKind::Timeout) } else { Outcome::ClosedBeforeIdentify };
                fx.push(Effect::Result { conn, peer, outcome });
            }
            let up = e.up();
            if e.conns.is_empty() {
                t.peers.remove(&peer);
            }
            if was_up && !up {
                fx.push(Effect::Down(peer));
            }
            t.version += 1;
        }
        Event::ClosePeer { peer } => {
            let Some(e) = t.peers.get_mut(&peer) else { return (t, fx) };
            let was_up = e.up();
            for (id, c) in &mut e.conns {
                if !c.closing {
                    c.closing = true;
                    fx.push(Effect::Close(*id));
                }
            }
            // Down at once: the plan dials it again without waiting for the
            // closes to land.
            if was_up {
                fx.push(Effect::Down(peer));
                t.version += 1;
            }
        }
        Event::Tick => {
            for e in t.peers.values_mut() {
                for (id, c) in &mut e.conns {
                    if !c.identified && !c.closing && now >= c.since + cfg.identify_within {
                        c.closing = true;
                        fx.push(Effect::Close(*id));
                    }
                }
            }
        }
    }
    (t, fx)
}

#[cfg(test)]
mod tests {
    use super::*;

    type T = PeerTable<u32, u32>;
    type E = Event<u32, u32>;

    fn run(t: T, events: &[E], now: u64) -> (T, Vec<Effect<u32, u32>>) {
        let cfg = Cfg::default();
        let mut all = Vec::new();
        let mut t = t;
        for e in events {
            let (next, fx) = step(&cfg, t, e.clone(), now);
            t = next;
            all.extend(fx);
        }
        (t, all)
    }

    #[test]
    fn a_peer_is_up_once_it_identifies_on_this_network() {
        let (t, fx) = run(
            T::default(),
            &[E::Dialing { peer: 1, conn: 10 }, E::Established { peer: 1, conn: 10, inbound: false }],
            0,
        );
        assert!(fx.is_empty(), "not a peer before identify: {fx:?}");
        assert!(view(&t).up.is_empty());
        assert_eq!(view(&t).outbound, 1);
        let (t, fx) = run(t, &[E::Identified { peer: 1, conn: 10, same_network: true }], 1);
        assert_eq!(fx, vec![Effect::Result { conn: 10, peer: 1, outcome: Outcome::Identified }, Effect::Up(1)]);
        assert_eq!(view(&t).up, BTreeSet::from([1]));
        // Identify again (a push): nothing new.
        let (_, fx) = run(t, &[E::Identified { peer: 1, conn: 10, same_network: true }], 2);
        assert!(fx.is_empty());
    }

    /// A Bootstrap at its inbound cap: the connection opens and closes
    /// before identify. No peer, no Up or Down, and the dial says so.
    #[test]
    fn a_connection_refused_at_a_limit_is_never_a_peer() {
        let (t, fx) = run(
            T::default(),
            &[
                E::Dialing { peer: 1, conn: 10 },
                E::Established { peer: 1, conn: 10, inbound: false },
                E::Closed { peer: 1, conn: 10 },
            ],
            0,
        );
        assert_eq!(fx, vec![Effect::Result { conn: 10, peer: 1, outcome: Outcome::ClosedBeforeIdentify }]);
        assert!(t.peers.is_empty() && t.dialing.is_empty());
    }

    #[test]
    fn the_last_identified_connection_closing_takes_the_peer_down() {
        let (t, _) = run(
            T::default(),
            &[
                E::Established { peer: 1, conn: 10, inbound: true },
                E::Identified { peer: 1, conn: 10, same_network: true },
                E::Established { peer: 1, conn: 11, inbound: false },
            ],
            0,
        );
        // The identified one closes; the other has not identified yet.
        let (t, fx) = run(t, &[E::Closed { peer: 1, conn: 10 }], 1);
        assert_eq!(fx, vec![Effect::Down(1)]);
        let (t, fx) = run(t, &[E::Identified { peer: 1, conn: 11, same_network: true }], 2);
        assert_eq!(fx, vec![Effect::Up(1)]);
        let (t, fx) = run(t, &[E::Closed { peer: 1, conn: 11 }], 3);
        assert_eq!(fx, vec![Effect::Down(1)]);
        assert!(t.peers.is_empty());
    }

    #[test]
    fn a_peer_on_another_network_is_disconnected_and_its_dial_says_so() {
        let (t, fx) = run(
            T::default(),
            &[
                E::Dialing { peer: 1, conn: 10 },
                E::Established { peer: 1, conn: 10, inbound: false },
                E::Identified { peer: 1, conn: 10, same_network: false },
            ],
            0,
        );
        assert_eq!(
            fx,
            vec![Effect::Result { conn: 10, peer: 1, outcome: Outcome::OtherNetwork }, Effect::Disconnect(1)]
        );
        assert!(view(&t).up.is_empty());
        // Its close: no second result, no Down.
        let (_, fx) = run(t, &[E::Closed { peer: 1, conn: 10 }], 1);
        assert!(fx.is_empty(), "{fx:?}");
    }

    #[test]
    fn a_connection_without_identify_is_closed_after_a_minute_once() {
        let (t, _) = run(T::default(), &[E::Established { peer: 1, conn: 10, inbound: true }], 0);
        let (t, fx) = run(t, &[E::Tick], 59_000);
        assert!(fx.is_empty());
        let (t, fx) = run(t, &[E::Tick], 60_000);
        assert_eq!(fx, vec![Effect::Close(10)]);
        let (t, fx) = run(t, &[E::Tick], 61_000);
        assert!(fx.is_empty(), "asked once");
        // Identify after the close was asked for: no flicker.
        let (_, fx) = run(t, &[E::Identified { peer: 1, conn: 10, same_network: true }], 62_000);
        assert!(fx.is_empty(), "{fx:?}");
    }

    /// A peer that did not answer the check after a long sleep is closed
    /// here: a dial whose connection had not identified yet ends as timed
    /// out, not refused; an identified peer goes down at once.
    #[test]
    fn closing_a_peer_after_a_sleep_is_not_a_refusal() {
        let (t, _) = run(
            T::default(),
            &[
                E::Established { peer: 1, conn: 10, inbound: false },
                E::Identified { peer: 1, conn: 10, same_network: true },
                E::Dialing { peer: 2, conn: 20 },
                E::Established { peer: 2, conn: 20, inbound: false },
            ],
            0,
        );
        let (t, fx) = run(t, &[E::ClosePeer { peer: 1 }, E::ClosePeer { peer: 2 }], 1);
        assert_eq!(fx, vec![Effect::Close(10), Effect::Down(1), Effect::Close(20)]);
        assert!(view(&t).up.is_empty(), "down as soon as its close is asked for");
        let (t, fx) = run(t, &[E::ClosePeer { peer: 1 }, E::ClosePeer { peer: 3 }], 2);
        assert!(fx.is_empty(), "asked once; an unknown peer is nothing to close");
        let (_, fx) = run(t, &[E::Closed { peer: 2, conn: 20 }, E::Closed { peer: 1, conn: 10 }], 3);
        assert_eq!(fx, vec![Effect::Result { conn: 20, peer: 2, outcome: Outcome::Failed(FailKind::Timeout) }]);
    }

    /// The table's own close for want of identify is a timeout, not a
    /// refusal by the other side.
    #[test]
    fn a_dial_closed_here_for_want_of_identify_timed_out() {
        let (t, _) = run(
            T::default(),
            &[E::Dialing { peer: 1, conn: 10 }, E::Established { peer: 1, conn: 10, inbound: false }],
            0,
        );
        let (t, _) = run(t, &[E::Tick], 60_000);
        let (_, fx) = run(t, &[E::Closed { peer: 1, conn: 10 }], 61_000);
        assert_eq!(fx, vec![Effect::Result { conn: 10, peer: 1, outcome: Outcome::Failed(FailKind::Timeout) }]);
    }

    #[test]
    fn a_peer_that_comes_back_has_a_new_count() {
        let (t, _) = run(
            T::default(),
            &[
                E::Established { peer: 1, conn: 10, inbound: true },
                E::Identified { peer: 1, conn: 10, same_network: true },
            ],
            0,
        );
        let first = view(&t).up_seq[&1];
        let (t, _) = run(
            t,
            &[
                E::Closed { peer: 1, conn: 10 },
                E::Established { peer: 1, conn: 11, inbound: true },
                E::Identified { peer: 1, conn: 11, same_network: true },
            ],
            1,
        );
        assert!(view(&t).up_seq[&1] > first);
    }

    #[test]
    fn a_dial_that_fails_says_why_and_untracked_ones_are_ignored() {
        let (t, fx) = run(
            T::default(),
            &[E::Dialing { peer: 1, conn: 10 }, E::DialFailed { conn: 10, kind: FailKind::NotFound }],
            0,
        );
        assert_eq!(fx, vec![Effect::Result { conn: 10, peer: 1, outcome: Outcome::Failed(FailKind::NotFound) }]);
        let (t2, fx) = run(t.clone(), &[E::DialFailed { conn: 99, kind: FailKind::Timeout }], 1);
        assert!(fx.is_empty());
        assert_eq!(t2, t);
    }

    #[test]
    fn events_with_no_row_are_illegal_and_change_nothing() {
        let (t, _) = run(T::default(), &[E::Established { peer: 1, conn: 10, inbound: true }], 0);
        for e in [
            E::Closed { peer: 2, conn: 10 },
            E::Closed { peer: 1, conn: 11 },
            E::Established { peer: 1, conn: 10, inbound: true },
            E::Dialing { peer: 1, conn: 10 },
        ] {
            let (t2, fx) = run(t.clone(), std::slice::from_ref(&e), 1);
            assert!(matches!(&fx[..], [Effect::Illegal { .. }]), "{e:?}: {fx:?}");
            assert_eq!(t2, t);
        }
    }

    #[test]
    fn dial_errors_are_told_apart_by_their_words() {
        assert_eq!(FailKind::of_words("Failed to obtain hidden service circuit"), FailKind::NotFound);
        assert_eq!(FailKind::of_words("tor operation timed out"), FailKind::Timeout);
        assert_eq!(FailKind::of_words("Connection refused (os error 111)"), FailKind::Unreachable);
        assert_eq!(FailKind::of_words("Dial error: Denied"), FailKind::Denied);
        assert_eq!(FailKind::of_words("something else"), FailKind::Other);
    }

    /// Random sequences of connection events, legal and not: the view's
    /// peers are exactly those with an open connection that identified and
    /// is not being closed; every tracked dial gets exactly one
    /// result, by the time its connection is gone; an illegal event changes
    /// nothing; Up and Down alternate per peer.
    #[test]
    fn random_runs_keep_the_view_exact() {
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let cfg = Cfg::default();
        for _ in 0..300 {
            let mut t = T::default();
            // conn -> (peer, identified, closing)
            let mut open: BTreeMap<u32, (u32, bool, bool)> = BTreeMap::new();
            // tracked dials: conn -> results so far
            let mut tracked: BTreeMap<u32, u32> = BTreeMap::new();
            let mut up_state: BTreeMap<u32, bool> = BTreeMap::new();
            let mut now = 0;
            for _ in 0..300 {
                now += rnd(5000);
                let peer = rnd(4) as u32;
                let conn = rnd(12) as u32;
                let e = match rnd(7) {
                    0 => E::Dialing { peer, conn },
                    1 => E::DialFailed { conn, kind: FailKind::Timeout },
                    2 => E::Established { peer, conn, inbound: rnd(2) == 0 },
                    3 => E::Closed { peer: open.get(&conn).map_or(peer, |o| o.0), conn },
                    4 => E::Identified { peer: open.get(&conn).map_or(peer, |o| o.0), conn, same_network: rnd(8) != 0 },
                    5 if rnd(10) == 0 => E::ClosePeer { peer },
                    _ => E::Tick,
                };
                let before = t.clone();
                let (after, fx) = step(&cfg, t, e.clone(), now);
                let is_illegal = fx.iter().any(|f| matches!(f, Effect::Illegal { .. }));
                if is_illegal {
                    assert_eq!(after, before, "an illegal event changed the table");
                }
                for f in &fx {
                    match f {
                        Effect::Close(c) => {
                            if let Some(o) = open.get_mut(c) {
                                o.2 = true;
                            }
                        }
                        Effect::Disconnect(p) => {
                            for o in open.values_mut().filter(|o| o.0 == *p) {
                                o.2 = true;
                            }
                        }
                        Effect::Result { conn, .. } => {
                            let n = tracked.get_mut(conn).expect("a result for a dial not tracked");
                            *n += 1;
                            assert_eq!(*n, 1, "a dial with two results");
                        }
                        Effect::Up(p) => assert_ne!(up_state.insert(*p, true), Some(true), "Up twice"),
                        Effect::Down(p) => assert_eq!(up_state.insert(*p, false), Some(true), "Down without Up"),
                        Effect::Illegal { .. } => {}
                    }
                }
                if !is_illegal {
                    // Mirror the table's rules in the simplest terms.
                    match &e {
                        E::Dialing { conn, .. } => {
                            tracked.insert(*conn, 0);
                        }
                        E::DialFailed { conn, .. } if before.dialing.contains_key(conn) => {
                            assert_eq!(tracked.remove(conn), Some(1), "a failed dial without its result");
                        }
                        E::Established { peer, conn, .. } => {
                            open.insert(*conn, (*peer, false, false));
                        }
                        E::Closed { conn, .. } => {
                            open.remove(conn);
                            if let Some(n) = tracked.remove(conn) {
                                assert_eq!(n, 1, "a dial whose connection closed without its result");
                            }
                        }
                        E::Identified { conn, same_network: true, .. } => {
                            if let Some(o) = open.get_mut(conn) {
                                o.1 |= !o.2;
                            }
                        }
                        _ => {}
                    }
                }
                let expect: BTreeSet<u32> = open.values().filter(|o| o.1 && !o.2).map(|o| o.0).collect();
                assert_eq!(view(&after).up, expect, "after {e:?}");
                t = after;
            }
        }
    }
}
