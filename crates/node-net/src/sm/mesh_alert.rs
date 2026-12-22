//! `NO_MESH` as a machine: peers connected, but none of them in this
//! node's votes mesh (or among its direct peers that take votes) for
//! [`MESH_EMPTY_ALERT_AFTER`].
//!
//! With no peer at all the machine is quiet: `NO_PEERS` speaks for that,
//! and a raised `NO_MESH` is cleared with its own line, not with "the votes
//! mesh has peers again". While raised, its words follow what gossip did
//! with the node's last vote. Not kept across a restart.

use crate::network::{mesh_alert_words, VoteSent, MESH_EMPTY_ALERT_AFTER};
use serde::{Deserialize, Serialize};

/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 1;

/// Where it stands.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshAlert {
    /// The mesh has peers, or no peer is connected.
    #[default]
    Quiet,
    /// Peers connected, the mesh empty since `since` (ms).
    Empty {
        /// Since when.
        since: u64,
    },
    /// Raised; its words said this of the last vote.
    Raised {
        /// Since when the mesh is empty.
        since: u64,
        /// The last vote its words named.
        last_vote: Option<VoteSent>,
    },
}

/// Every 30 s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tick {
    /// Peers connected.
    pub peers: usize,
    /// Peers in the votes mesh, and direct peers that take votes.
    pub votes_peers: usize,
    /// What gossip did with the node's last vote.
    pub last_vote: Option<VoteSent>,
}

/// What the network does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Raise `NO_MESH` with these words, or change them.
    Raise(String),
    /// Clear it, and say why in the log.
    Clear(Why),
}

/// Why `NO_MESH` was cleared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Why {
    /// The votes mesh has peers again.
    MeshBack,
    /// No peer at all: `NO_PEERS` speaks for that.
    NoPeers,
}

impl Why {
    /// The log line.
    pub fn words(self) -> &'static str {
        match self {
            Why::MeshBack => "the votes mesh has peers again",
            Why::NoPeers => "no peer is connected: NO_PEERS speaks for this, not the empty votes mesh",
        }
    }
}

/// One step at `now` (ms).
pub fn step(s: MeshAlert, t: Tick, now: u64) -> (MeshAlert, Vec<Effect>) {
    let after = MESH_EMPTY_ALERT_AFTER.as_millis() as u64;
    if t.peers == 0 || t.votes_peers > 0 {
        let fx = match s {
            MeshAlert::Raised { .. } => vec![Effect::Clear(if t.peers == 0 { Why::NoPeers } else { Why::MeshBack })],
            _ => vec![],
        };
        return (MeshAlert::Quiet, fx);
    }
    let since = match s {
        MeshAlert::Quiet => now,
        MeshAlert::Empty { since } | MeshAlert::Raised { since, .. } => since,
    };
    let minutes = now.saturating_sub(since) / 60_000;
    match s {
        MeshAlert::Raised { last_vote, .. } if last_vote == t.last_vote => (s, vec![]),
        MeshAlert::Raised { .. } => (
            MeshAlert::Raised { since, last_vote: t.last_vote },
            vec![Effect::Raise(mesh_alert_words(t.peers, minutes, t.last_vote))],
        ),
        _ if now.saturating_sub(since) >= after => (
            MeshAlert::Raised { since, last_vote: t.last_vote },
            vec![Effect::Raise(mesh_alert_words(t.peers, minutes, t.last_vote))],
        ),
        _ => (MeshAlert::Empty { since }, vec![]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: u64 = 60_000;

    fn tick(peers: usize, votes_peers: usize, last_vote: Option<VoteSent>) -> Tick {
        Tick { peers, votes_peers, last_vote }
    }

    #[test]
    fn raised_after_ten_minutes_with_peers_and_an_empty_mesh() {
        let (s, fx) = step(MeshAlert::Quiet, tick(3, 0, None), 0);
        assert_eq!((s, fx), (MeshAlert::Empty { since: 0 }, vec![]));
        let (s, fx) = step(s, tick(3, 0, None), 9 * MIN);
        assert!(fx.is_empty());
        let (s, fx) = step(s, tick(3, 0, None), 10 * MIN);
        assert_eq!(s, MeshAlert::Raised { since: 0, last_vote: None });
        assert!(
            matches!(&fx[..], [Effect::Raise(w)] if w.contains("3 peers are connected") && w.contains("10 minutes"))
        );
        // Raised once; again when the last vote's fate changes.
        let (s, fx) = step(s, tick(3, 0, None), 11 * MIN);
        assert!(fx.is_empty());
        let (s, fx) = step(s, tick(3, 0, Some(VoteSent::Sent)), 12 * MIN);
        assert!(matches!(&fx[..], [Effect::Raise(w)] if w.contains("went out")));
        let (s, fx) = step(s, tick(3, 1, Some(VoteSent::Sent)), 13 * MIN);
        assert_eq!((s, fx), (MeshAlert::Quiet, vec![Effect::Clear(Why::MeshBack)]));
    }

    /// With no peer at all it gives way to NO_PEERS, with its own line (the
    /// one before said "the votes mesh has peers again" with a mesh of 0).
    #[test]
    fn no_peer_at_all_clears_it_with_its_own_line() {
        let s = MeshAlert::Raised { since: 0, last_vote: None };
        let (s, fx) = step(s, tick(0, 0, None), 20 * MIN);
        assert_eq!((s, fx), (MeshAlert::Quiet, vec![Effect::Clear(Why::NoPeers)]));
        // Not raised: nothing to clear.
        let (s, fx) = step(MeshAlert::Empty { since: 0 }, tick(0, 0, None), MIN);
        assert_eq!((s, fx), (MeshAlert::Quiet, vec![]));
    }

    /// Random runs: raised only with peers and an empty mesh for ten
    /// minutes; cleared only from raised; quiet whenever there is no peer
    /// or a mesh. State and effects go through JSON and back.
    #[test]
    fn random_runs_keep_the_rules() {
        let mut seed = 0x0bad_5eed_1234_5678u64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        let votes = [None, Some(VoteSent::Sent), Some(VoteSent::NoPeer)];
        for _ in 0..300 {
            let mut s = MeshAlert::Quiet;
            let mut now = 0;
            let mut empty_since: Option<u64> = None;
            for _ in 0..300 {
                now += 30_000 + rnd(30_000);
                let t = tick(rnd(4) as usize, if rnd(5) == 0 { 1 } else { 0 }, votes[rnd(3) as usize]);
                let (next, fx) = step(s, t, now);
                if t.peers == 0 || t.votes_peers > 0 {
                    empty_since = None;
                    assert_eq!(next, MeshAlert::Quiet);
                } else {
                    empty_since.get_or_insert(now);
                }
                for f in &fx {
                    match f {
                        Effect::Raise(_) => {
                            assert!(t.peers > 0 && t.votes_peers == 0);
                            assert!(now - empty_since.unwrap() >= MESH_EMPTY_ALERT_AFTER.as_millis() as u64);
                        }
                        Effect::Clear(_) => assert!(matches!(s, MeshAlert::Raised { .. })),
                    }
                    let back: Effect = serde_json::from_str(&serde_json::to_string(f).unwrap()).unwrap();
                    assert_eq!(&back, f);
                }
                let back: MeshAlert = serde_json::from_str(&serde_json::to_string(&next).unwrap()).unwrap();
                assert_eq!(back, next);
                s = next;
            }
        }
    }

    #[test]
    fn a_blip_in_the_mesh_starts_the_count_again() {
        let (s, _) = step(MeshAlert::Quiet, tick(2, 0, None), 0);
        let (s, _) = step(s, tick(2, 1, None), 9 * MIN);
        let (s, fx) = step(s, tick(2, 0, None), 10 * MIN);
        assert_eq!((s, fx), (MeshAlert::Empty { since: 10 * MIN }, vec![]));
    }
}
