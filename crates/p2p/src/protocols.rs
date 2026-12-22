//! Protocol names: the four sync protocols of P53 section 8.3, the history
//! protocol the validator node adds for D130 (`docs/node/ARCHITECTURE.md`
//! section 3.5), peer exchange (`/peers`), Kademlia's and identify's.

use std::ops::RangeInclusive;

use libp2p::StreamProtocol;

use crate::provisional;
use crate::topics::network_tag;

/// A request-response sync protocol (section 8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SyncProtocol {
    /// cycleDay and a page cursor; answered with valid votes, ascending keyId.
    Votes,
    /// A list of grantHash, or an account with an authVersion floor; answered
    /// with the grants.
    Grants,
    /// A cycleDay or a rosterRoot; answered with certificates or the Roster.
    Objects,
    /// A cycleDay, or a range of up to 64 cycleDays; answered with the T
    /// proofs held for them, at most one per program and cycle, ascending
    /// cycleDay (sections 4.6 and 8.3, D119).
    Proofs,
    /// A page of a history bundle by its agreed `historyRoot` (D130): how a
    /// joining node takes the history from the network. Not in P53 section
    /// 8.3; the node architecture adds it (its section 15 lists it for the
    /// owner).
    History,
    /// Peer exchange (the peer-to-peer release): a node's signed peer
    /// records, its own and those of peers it dialed. Not a sync protocol,
    /// and never answered by the node: node-net answers it from its own
    /// state. Its payloads are small ([`SyncProtocol::max_request_bytes`],
    /// [`SyncProtocol::max_response_bytes`]).
    Peers,
}

impl SyncProtocol {
    /// Every request-response protocol: the sync protocols and `/peers`.
    pub const ALL: [SyncProtocol; 6] = [
        SyncProtocol::Votes,
        SyncProtocol::Grants,
        SyncProtocol::Objects,
        SyncProtocol::Proofs,
        SyncProtocol::History,
        SyncProtocol::Peers,
    ];

    /// The protocol string negotiated on the stream.
    pub fn name(self) -> &'static str {
        match self {
            SyncProtocol::Votes => "/6529/validator/1/sync/votes",
            SyncProtocol::Grants => "/6529/validator/1/sync/grants",
            SyncProtocol::Objects => "/6529/validator/1/sync/objects",
            SyncProtocol::Proofs => "/6529/validator/1/sync/proofs",
            SyncProtocol::History => "/6529/validator/1/sync/history",
            SyncProtocol::Peers => "/6529/validator/1/peers",
        }
    }

    /// The largest request the codec reads or writes on this protocol.
    pub fn max_request_bytes(self) -> usize {
        match self {
            SyncProtocol::Peers => provisional::MAX_PEERS_REQUEST_BYTES,
            _ => provisional::MAX_SYNC_REQUEST_BYTES,
        }
    }

    /// The largest answer the codec reads or writes on this protocol: a
    /// peer asked for records can't make the asker read megabytes.
    pub fn max_response_bytes(self) -> usize {
        match self {
            SyncProtocol::Peers => provisional::MAX_PEERS_RESPONSE_BYTES,
            _ => provisional::MAX_SYNC_RESPONSE_BYTES,
        }
    }

    /// As a libp2p stream protocol.
    pub fn stream_protocol(self) -> StreamProtocol {
        StreamProtocol::new(self.name())
    }

    /// Whether a request of this protocol goes only over a connection open
    /// when it is sent, and never dials: `/peers`, which a node asks of the
    /// peers connected to it, so a peer that closed its connection is never
    /// dialed back for it. A sync protocol's request dials a peer not
    /// connected, as request-response does.
    pub fn connected_only(self) -> bool {
        self == SyncProtocol::Peers
    }
}

impl std::fmt::Display for SyncProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// Kademlia's protocol (section 8.1).
pub const KAD_PROTOCOL: &str = "/6529/validator/1/kad";

/// Reserved for desktop pairing (section 14, milestone M8). Not served yet.
pub const CONTROL_PROTOCOL: &str = "/6529/validator/1/control";

/// The name in identify's agent string. Every release up to 0.1.0-rc.8
/// sent it alone.
pub const AGENT_VERSION: &str = "6529-validator";

/// The longest agent string a host keeps of a peer, in characters.
pub const MAX_AGENT_CHARS: usize = 64;

/// The longest release name [`agent_release`] reads.
const MAX_RELEASE_CHARS: usize = 32;

/// identify's agent string from 0.1.0-rc.9 on: `6529-validator/<release>`,
/// so a node can count its peers by release (6529's sentries count a new
/// release's adoption as it happens; the daily reports say it once a day).
/// The release is the same on every machine that runs it. Nothing per
/// machine or per build is sent: no platform, no commit, no software ID (a
/// development build's is one per commit, which would tell a node behind
/// Tor apart across sessions with a fresh peer ID each). Self-reported and
/// unsigned: nothing decides anything on it.
pub fn agent_version(release: &str) -> String {
    format!("{AGENT_VERSION}/{release}")
}

/// What a peer's agent string says of its release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentRelease<'a> {
    /// `6529-validator/<release>` ([`agent_version`]), with anything after
    /// a space left for later releases to add.
    Release(&'a str),
    /// `6529-validator` alone: a release up to 0.1.0-rc.8.
    Unversioned,
    /// Anything else: other software, or a release name this build can't
    /// read.
    Other,
}

/// The release in a peer's agent string: letters, digits, `.`, `+` and
/// `-`, at most 32 characters.
pub fn agent_release(agent: &str) -> AgentRelease<'_> {
    if agent == AGENT_VERSION {
        return AgentRelease::Unversioned;
    }
    let Some(rest) = agent.strip_prefix(AGENT_VERSION).and_then(|r| r.strip_prefix('/')) else {
        return AgentRelease::Other;
    };
    let release = rest.split(' ').next().unwrap_or_default();
    let readable = !release.is_empty()
        && release.len() <= MAX_RELEASE_CHARS
        && release.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'));
    if readable {
        AgentRelease::Release(release)
    } else {
        AgentRelease::Other
    }
}

/// A peer's agent string as a host keeps it: its first [`MAX_AGENT_CHARS`]
/// characters, each printable ASCII or a `?` in its place. A peer chooses
/// it freely.
pub fn sanitized_agent(raw: &str) -> String {
    raw.chars().take(MAX_AGENT_CHARS).map(|c| if c == ' ' || c.is_ascii_graphic() { c } else { '?' }).collect()
}

/// identify's protocol version for network `network_id`. Peers announcing
/// another network are disconnected.
pub fn identify_protocol_version(network_id: &[u8; 32]) -> String {
    format!("/6529/validator/1/{}", network_tag(network_id))
}

/// The cycles a joining node fetches votes, certificates and T proofs for:
/// the lease plus the current cycle (section 8.3), clamped at cycle 0.
pub fn sync_history(current_cycle: u32) -> RangeInclusive<u32> {
    current_cycle.saturating_sub(provisional::LEASE_CYCLES)..=current_cycle
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let names: Vec<&str> = SyncProtocol::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(
            names,
            [
                "/6529/validator/1/sync/votes",
                "/6529/validator/1/sync/grants",
                "/6529/validator/1/sync/objects",
                "/6529/validator/1/sync/proofs",
                "/6529/validator/1/sync/history",
                "/6529/validator/1/peers"
            ]
        );
        // `/peers` reads small payloads; the sync protocols keep theirs.
        assert!(SyncProtocol::Peers.max_response_bytes() <= 64 * 1024);
        assert_eq!(SyncProtocol::Votes.max_response_bytes(), provisional::MAX_SYNC_RESPONSE_BYTES);
        // Only `/peers` never dials.
        let connected_only: Vec<SyncProtocol> = SyncProtocol::ALL.into_iter().filter(|p| p.connected_only()).collect();
        assert_eq!(connected_only, [SyncProtocol::Peers]);
        assert_eq!(identify_protocol_version(&provisional::network_id()), "/6529/validator/1/305a60a8");
    }

    #[test]
    fn the_agent_string_names_the_release_and_reads_back() {
        assert_eq!(agent_version("0.1.0-rc.9"), "6529-validator/0.1.0-rc.9");
        assert_eq!(agent_release(&agent_version("0.1.0-rc.9")), AgentRelease::Release("0.1.0-rc.9"));
        assert_eq!(agent_release(&agent_version("0.1.0")), AgentRelease::Release("0.1.0"));
        // A later release may add a comment after a space.
        assert_eq!(agent_release("6529-validator/0.1.1 (abcd1234)"), AgentRelease::Release("0.1.1"));
        // What every release up to rc.8 sent.
        assert_eq!(agent_release(AGENT_VERSION), AgentRelease::Unversioned);
        for other in [
            "",
            "rust-libp2p/0.57.0",
            "6529-validator/",
            "6529-validator/ 0.1.0",
            "6529-validator0.1.0",
            "6529-validatorx/0.1.0",
            "6529-validator/0.1.0;rm",
            "6529-validator/0.1.0\u{7}",
            "6529-validator/0.1.0-rc.9-and-a-name-far-too-long-for-a-release",
        ] {
            assert_eq!(agent_release(other), AgentRelease::Other, "{other:?}");
        }
    }

    #[test]
    fn a_peer_agent_is_kept_short_and_printable() {
        assert_eq!(sanitized_agent("6529-validator/0.1.0-rc.9"), "6529-validator/0.1.0-rc.9");
        assert_eq!(sanitized_agent("a\u{1b}[2Jb\tc\u{e9}d\n"), "a?[2Jb?c?d?");
        let long = "x".repeat(200);
        assert_eq!(sanitized_agent(&long), "x".repeat(MAX_AGENT_CHARS));
        // Cut by characters: a multi-byte one at the edge is one `?`.
        let edge = format!("{}\u{1f600}tail", "y".repeat(MAX_AGENT_CHARS - 1));
        assert_eq!(sanitized_agent(&edge), format!("{}?", "y".repeat(MAX_AGENT_CHARS - 1)));
    }

    #[test]
    fn eight_cycles_of_history() {
        assert_eq!(sync_history(20_737), 20_730..=20_737);
        assert_eq!(sync_history(20_737).count(), 8);
        assert_eq!(sync_history(3), 0..=3);
    }
}
