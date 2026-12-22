//! When this node asks peers again for every grant they hold, because it
//! may have left one for want of weights.
//!
//! Gossip judges a grant by this node's latest computed weights (P53 §8.4).
//! A node with none yet, a joiner still taking its history for one, leaves
//! the grant. The catch-up after a start, a join or a wake asks peers for
//! every grant once weights exist, but it stops twelve hours after its
//! trigger; a joiner whose first weights come later would never ask, and
//! would miss the grant that authorizes its own key until a restart.
//!
//! So a grant that may have been left is remembered here, and once weights
//! and a peer are present, and no catch-up is still to ask for grants, two
//! peers are asked for every grant they hold. The flag ends when a peer
//! answers such a request, this machine's or a catch-up's; while a
//! catch-up is still to ask, this waits for it, and an ask that got no
//! answer is made again after [`GAP_SECS`]. Nothing is saved: a process
//! starts as if a grant was left before it ([`Reask::start`]). That costs
//! nothing when the start's catch-up is answered, and one ask to two peers
//! when it is not. Since the weights never go back to none, gossip can
//! leave a grant only before the first ask; [`Event::Left`] then only names
//! the reason.
//!
//! Grants are judged as ever; this decides only when the node asks.

use serde::{Deserialize, Serialize};

/// The shortest time between two asks, protocol seconds.
pub const GAP_SECS: u64 = 6 * 3600;

/// How many peers one ask goes to.
pub const PEERS: u32 = 2;

/// Why a grant may be missing here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Left {
    /// The process started: a grant may have been left before it.
    Start,
    /// Gossip brought a grant while this node had no weights to judge it by.
    Gossip,
}

/// The machine's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reask {
    /// Why a grant may be missing, until an answer covers it.
    pub left: Option<Left>,
    /// When this machine last asked (protocol seconds).
    pub asked_at: Option<u64>,
}

/// What the machine is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Gossip left a grant for want of weights.
    Left,
    /// A peer answered a request for every grant it holds (this machine's
    /// or a catch-up's).
    Answered,
    /// Each driver pass.
    Pass {
        /// This node holds computed weights.
        weights: bool,
        /// A peer is connected.
        peers: bool,
        /// A catch-up is still to ask for every grant.
        catch_up_asks: bool,
    },
}

/// What the shell does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Ask `peers` peers for every grant they hold, and log why.
    Ask {
        /// How many peers.
        peers: u32,
        /// Why.
        why: Left,
    },
}

impl Reask {
    /// The state at every process start.
    pub fn start() -> Self {
        Reask { left: Some(Left::Start), asked_at: None }
    }
}

/// One step. Every event is legal in every state.
pub fn step(s: Reask, e: Event, now: u64) -> (Reask, Vec<Effect>) {
    match e {
        Event::Left => (Reask { left: Some(Left::Gossip), ..s }, vec![]),
        Event::Answered => (Reask { left: None, ..s }, vec![]),
        Event::Pass { weights, peers, catch_up_asks } => {
            let Some(why) = s.left else { return (s, vec![]) };
            let gap_passed = s.asked_at.is_none_or(|t| now >= t.saturating_add(GAP_SECS));
            if weights && peers && !catch_up_asks && gap_passed {
                (Reask { left: Some(why), asked_at: Some(now) }, vec![Effect::Ask { peers: PEERS, why }])
            } else {
                (s, vec![])
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;
    const READY: Event = Event::Pass { weights: true, peers: true, catch_up_asks: false };

    fn gossip_left() -> Reask {
        Reask { left: Some(Left::Gossip), asked_at: None }
    }

    #[test]
    fn a_left_grant_is_asked_for_once_weights_and_a_peer_are_here() {
        let (s, fx) = step(gossip_left(), READY, NOW);
        assert_eq!(fx, vec![Effect::Ask { peers: 2, why: Left::Gossip }]);
        assert_eq!(s, Reask { left: Some(Left::Gossip), asked_at: Some(NOW) });
        // An answer ends it.
        let (s, _) = step(s, Event::Answered, NOW + 30);
        assert_eq!(step(s, READY, NOW + GAP_SECS).1, vec![]);
    }

    /// An ask that got no answer (the request timed out over Tor) is made
    /// again, six hours later.
    #[test]
    fn an_ask_without_an_answer_is_made_again_after_six_hours() {
        let (s, _) = step(gossip_left(), READY, NOW);
        assert_eq!(step(s, READY, NOW + GAP_SECS - 1).1, vec![]);
        assert_eq!(step(s, READY, NOW + GAP_SECS).1, vec![Effect::Ask { peers: 2, why: Left::Gossip }]);
    }

    #[test]
    fn nothing_is_asked_without_weights_a_peer_or_while_a_catch_up_asks() {
        for pass in [
            Event::Pass { weights: false, peers: true, catch_up_asks: false },
            Event::Pass { weights: true, peers: false, catch_up_asks: false },
            // A chain switch is a start: its catch-up asks, and this adds nothing.
            Event::Pass { weights: true, peers: true, catch_up_asks: true },
        ] {
            assert_eq!(step(gossip_left(), pass, NOW), (gossip_left(), vec![]), "{pass:?}");
        }
        assert_eq!(step(Reask { left: None, asked_at: None }, READY, NOW).1, vec![], "no grant left");
    }

    /// While a catch-up is still to ask for grants this waits; once it has
    /// asked, its answer ends the flag, and without one this asks itself.
    #[test]
    fn a_catch_up_that_got_no_answer_leaves_it_to_this() {
        let asking = Event::Pass { weights: true, peers: true, catch_up_asks: true };
        assert_eq!(step(gossip_left(), asking, NOW).1, vec![]);
        assert_eq!(step(gossip_left(), READY, NOW + 600).1, vec![Effect::Ask { peers: 2, why: Left::Gossip }]);
        let (s, _) = step(gossip_left(), Event::Answered, NOW + 600);
        assert_eq!(step(s, READY, NOW + 600).1, vec![]);
    }

    /// A restart forgets what gossip left; the start stands in for it, and
    /// an answer to the start's catch-up covers it.
    #[test]
    fn a_restart_asks_once_unless_the_starts_catch_up_was_answered() {
        let (_, fx) = step(Reask::start(), READY, NOW);
        assert_eq!(fx, vec![Effect::Ask { peers: 2, why: Left::Start }]);
        let (s, _) = step(Reask::start(), Event::Answered, NOW);
        assert_eq!(step(s, READY, NOW).1, vec![]);
        // Gossip after the start says why more precisely.
        let (s, _) = step(Reask::start(), Event::Left, NOW);
        assert_eq!(s.left, Some(Left::Gossip));
    }
}
