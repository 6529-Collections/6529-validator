//! Validator v1's peer-to-peer layer: the libp2p host of the network P53
//! section 8 (the validator rules), with the built-in Tor client of
//! section 8.1 (VA19).
//!
//! | Module | Contents | P53 |
//! | --- | --- | --- |
//! | [`chain`] | The 6529 chain's two gossip topics and two request protocols, `/6529/validator/1/<chain tag>/<name>`, their caps and list frame | P61 3.5 |
//! | [`topics`] | The six gossip topics and `releases` (the signed release list), `/6529/validator/1/<id8>/<name>` | 8.2 |
//! | [`protocols`] | The four sync protocols, the node's history protocol (D130), peer exchange (`/peers`), Kademlia's and identify's names | 8.1, 8.3 |
//! | [`codec`] | Length-prefixed opaque payloads for the sync protocols, read as they arrive and charged per peer and across peers before the body; deadlines on bodies and answers | 7.1, 8.3, 8.4 |
//! | [`validation`] | The application's Accept / Ignore / Reject hook | 8.2 |
//! | [`scoring`] | Gossipsub peer scoring and the application score (rejected share, late rejects, ignore floods) | 8.4 |
//! | [`limits`] | Request, answer, gossip and connection limits, per peer (kept across reconnects) and across peers | 8.4 |
//! | `gate` | The gossip gate in front of gossipsub: limits before gossipsub keeps any state, ignored messages validated afresh | 8.2, 8.4 |
//! | [`onion`] | Onion multiaddrs | 8.1 |
//! | `tor` | Arti, its libp2p transport and onion services (feature `tor`) | 8.1 |
//! | [`transport`] | The memory, clearnet, home (Tor), relay fallback and rack (clearnet and onion) stacks | 8.1 |
//! | [`traffic`] | What each protocol's streams carry, and within each gossipsub each topic and control part, for the node's hourly line | |
//! | [`host`] | The host, its handle and events; sentry-only mode | 8 |
//! | [`closes`] | Why the host's connections closed: counted by cause, and logged | |
//! | [`probe`] | The delay probe: how long a byte written now waits on the host's uplink, on clearnet and over Tor | |
//! | [`ceiling`] | A Tor host's ceiling on its lower-ranked bytes, from the rate its uplink delivers | |
//! | [`providers`] | The wave relays' provider records a Kademlia server keeps: their addresses, one a source network, at most 20 a key | |
//! | [`provisional`] | Every tunable value, the owner's decisions (D144) included | 18 |
//!
//! Gossipsub runs with `StrictNoSign` (anonymous messages), message IDs
//! `keccak256(topic || data)[..20]`, and validation by the application
//! before forwarding, off the host's task. Payloads are opaque: the protocol crate
//! decodes them and supplies the [`MessageValidator`]; this crate never
//! depends on it.
//!
//! The host does network I/O (it is the crate's purpose) and nothing else:
//! no files, except Arti's state and cache directories that the caller names.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod behaviour;
pub mod ceiling;
pub mod chain;
pub mod closes;
pub mod codec;
pub mod dial_failure;
mod gate;
pub mod host;
mod identify_jitter;
pub mod limits;
pub mod onion;
pub mod pinger;
pub mod probe;
pub mod protocols;
pub mod providers;
pub mod provisional;
pub mod scoring;
pub mod sm;
pub mod topics;
#[cfg(feature = "tor")]
pub mod tor;
pub mod traffic;
pub mod transport;
pub mod validation;
pub mod wss;

pub use behaviour::{message_id, relay_service_config};
pub use bytes::Bytes;
pub use chain::{
    ChainBudget, ChainConfig, ChainEvents, ChainMessage, ChainProtocol, ChainTag, ChainTopic, VoteForward, VotePiece,
    VoteSchedule, VoteStats, VoteTicket,
};
pub use closes::ConnectionCloses;
pub use dial_failure::DialFailure;
pub use host::{
    peer_of, Event, Events, GossipHealth, GossipMessage, Host, HostConfig, HostError, HostHandle, Identity, Mode,
    RequestError, RequestFailure, SyncRequest, SyncResponder,
};
pub use libp2p::gossipsub::{MessageId, PublishError};
pub use libp2p::identity;
pub use libp2p::identity::Keypair;
pub use libp2p::swarm::ConnectionId;
pub use libp2p::{multiaddr, Multiaddr, PeerId};
pub use protocols::SyncProtocol;
pub use providers::ProviderRecordStats;
pub use scoring::PeerStats;
pub use topics::Topic;
pub use transport::TransportKind;
pub use validation::{AcceptAll, MessageValidator, Validation};
