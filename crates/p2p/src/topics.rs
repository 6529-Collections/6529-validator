//! The six gossip topics of P53 section 8.2, and `releases`, the signed
//! release list (`docs/releases-feed.md`, added in 0.1.0-rc.5).
//!
//! Names are `/6529/validator/1/<NETWORK_ID first 8 hex>/<name>`, so a test
//! network and v1 never share a mesh.

use libp2p::gossipsub::{IdentTopic, MessageId, TopicHash};

use crate::provisional;

/// A v1 gossip topic.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Topic {
    /// Votes (schema 0x5301).
    Votes,
    /// Grants (0x5302).
    Grants,
    /// Certificates (0x5303).
    Certs,
    /// CycleReports and CompareReports (0x5304, 0x5305).
    Reports,
    /// Equivocation evidence (0x5306).
    Evidence,
    /// T proofs (0x5308; sections 4.6 and 8.2, D119).
    Proofs,
    /// The signed release list and its signature (`docs/releases-feed.md`):
    /// not a protocol object. Nodes older than 0.1.0-rc.5 do not subscribe
    /// to it, so they neither receive nor forward it.
    Releases,
}

impl Topic {
    /// Every topic, in a fixed order.
    pub const ALL: [Topic; 7] =
        [Topic::Votes, Topic::Grants, Topic::Certs, Topic::Reports, Topic::Evidence, Topic::Proofs, Topic::Releases];

    /// The topic's last name component.
    pub fn name(self) -> &'static str {
        match self {
            Topic::Votes => "votes",
            Topic::Grants => "grants",
            Topic::Certs => "certs",
            Topic::Reports => "reports",
            Topic::Evidence => "evidence",
            Topic::Proofs => "proofs",
            Topic::Releases => "releases",
        }
    }

    /// The largest payload this topic carries (P53 section 7.1). Larger
    /// messages are rejected on receipt and refused on publish.
    pub fn max_message_bytes(self) -> usize {
        match self {
            Topic::Votes => provisional::MAX_VOTE_BYTES,
            Topic::Grants => provisional::MAX_GRANT_BYTES,
            Topic::Certs => provisional::MAX_CERT_BYTES,
            Topic::Reports => provisional::MAX_REPORT_BYTES,
            Topic::Evidence => provisional::MAX_EVIDENCE_BYTES,
            Topic::Proofs => provisional::MAX_TPROOF_BYTES,
            Topic::Releases => provisional::MAX_RELEASES_BYTES,
        }
    }

    /// The full topic string on network `network_id`.
    pub fn full_name(self, network_id: &[u8; 32]) -> String {
        format!("/6529/validator/1/{}/{}", network_tag(network_id), self.name())
    }

    fn index(self) -> usize {
        match self {
            Topic::Votes => 0,
            Topic::Grants => 1,
            Topic::Certs => 2,
            Topic::Reports => 3,
            Topic::Evidence => 4,
            Topic::Proofs => 5,
            Topic::Releases => 6,
        }
    }
}

impl std::fmt::Display for Topic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// The first 8 lowercase hex digits of a NETWORK_ID.
pub fn network_tag(network_id: &[u8; 32]) -> String {
    network_id[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// The gossipsub topic hashes of one network.
#[derive(Clone, Debug)]
pub struct Topics {
    idents: [IdentTopic; 7],
}

impl Topics {
    /// The topics on network `network_id`.
    pub fn new(network_id: &[u8; 32]) -> Self {
        Self { idents: Topic::ALL.map(|t| IdentTopic::new(t.full_name(network_id))) }
    }

    /// The gossipsub topic of `topic`.
    pub fn ident(&self, topic: Topic) -> &IdentTopic {
        &self.idents[topic.index()]
    }

    /// The gossipsub hash of `topic`.
    pub fn hash(&self, topic: Topic) -> TopicHash {
        self.idents[topic.index()].hash()
    }

    /// The message ID of `data` on `topic`: `keccak256(topic || data)[..20]`
    /// with the topic's full name (section 8.2, as amended).
    pub fn message_id(&self, topic: Topic, data: &[u8]) -> MessageId {
        crate::message_id(self.idents[topic.index()].hash().as_str(), data)
    }

    /// Which topic a gossipsub hash names, if it is one of ours.
    pub fn topic_of(&self, hash: &TopicHash) -> Option<Topic> {
        Topic::ALL.into_iter().find(|t| self.idents[t.index()].hash() == *hash)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v1_topic_names() {
        let id = provisional::network_id();
        assert_eq!(network_tag(&id), "305a60a8");
        let names: Vec<String> = Topic::ALL.iter().map(|t| t.full_name(&id)).collect();
        assert_eq!(
            names,
            [
                "/6529/validator/1/305a60a8/votes",
                "/6529/validator/1/305a60a8/grants",
                "/6529/validator/1/305a60a8/certs",
                "/6529/validator/1/305a60a8/reports",
                "/6529/validator/1/305a60a8/evidence",
                "/6529/validator/1/305a60a8/proofs",
                "/6529/validator/1/305a60a8/releases",
            ]
        );
    }

    #[test]
    fn other_network_other_mesh() {
        let v1 = Topics::new(&provisional::network_id());
        let mut other_id = provisional::network_id();
        other_id[0] ^= 1;
        let other = Topics::new(&other_id);
        for t in Topic::ALL {
            assert_ne!(v1.hash(t), other.hash(t));
            assert_eq!(v1.topic_of(&v1.hash(t)), Some(t));
            assert_eq!(v1.topic_of(&other.hash(t)), None);
        }
    }
}
