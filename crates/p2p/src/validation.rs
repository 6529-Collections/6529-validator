//! Application validation of gossip (P53 section 8.2): every message is
//! checked by the application before it is forwarded.
//!
//! Payloads are opaque bytes here. The protocol crate decodes them and
//! supplies a [`MessageValidator`]; this crate only applies the topic's size
//! limit first and turns the verdict into gossipsub's acceptance and the
//! peer's score.

use libp2p::gossipsub::MessageAcceptance;
use libp2p::PeerId;

use crate::topics::Topic;

/// The application's verdict on one gossip message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Validation {
    /// Valid: deliver it and forward it to the mesh.
    Accept,
    /// Not forwarded: out of window, a duplicate under another rule, an
    /// unknown grant pending a fetch. Not final either: a later copy of the
    /// same message, from any peer, is validated again (P53 section 8.2, as
    /// amended). No penalty for one; a sustained flood of them costs the
    /// relaying peer score (the ignore load).
    Ignore,
    /// Invalid: bad signature or encoding. Not forwarded, and the peer that
    /// relayed it loses score (gossipsub P4 and the application score).
    Reject,
}

impl From<Validation> for MessageAcceptance {
    fn from(v: Validation) -> Self {
        match v {
            Validation::Accept => MessageAcceptance::Accept,
            Validation::Ignore => MessageAcceptance::Ignore,
            Validation::Reject => MessageAcceptance::Reject,
        }
    }
}

/// The application's validation hook.
///
/// It runs for every gossip message that passes the size check and its
/// peer's limits, on tokio's blocking pool, a few at a time
/// ([`crate::provisional::VALIDATION_WORKERS`]), never on the host's task.
/// Peers' messages are served in turn, so a slow callback delays its own
/// relayer's messages first; a message that waits past
/// [`crate::provisional::VALIDATION_DEADLINE`] is ignored unvalidated.
/// Decode, check signatures, and return.
///
/// Work that must wait (fetching an unknown grant) returns
/// [`Validation::Ignore`] and is done elsewhere. An ignored message is not
/// final: the next copy any peer relays is validated again, and if it is
/// accepted then it is delivered, and forwarded once gossipsub has forgotten
/// the first copy ([`crate::provisional::DUPLICATE_CACHE_TIME`]). It also
/// comes back through sync. Accepted and rejected messages are final for
/// [`crate::provisional::VERDICT_TIME`]: a later copy is not validated
/// again. A callback that panics ignores the message.
pub trait MessageValidator: Send + Sync + 'static {
    /// Judge `data`, received on `topic` from `propagation_source` (the peer
    /// that relayed it, not necessarily its author: gossip is unsigned).
    fn validate(&self, topic: Topic, propagation_source: &PeerId, data: &[u8]) -> Validation;
}

impl<F> MessageValidator for F
where
    F: Fn(Topic, &PeerId, &[u8]) -> Validation + Send + Sync + 'static,
{
    fn validate(&self, topic: Topic, propagation_source: &PeerId, data: &[u8]) -> Validation {
        self(topic, propagation_source, data)
    }
}

/// A validator that accepts every message within its topic's size limit.
/// For tools and tests only: a node must validate.
#[derive(Clone, Copy, Debug, Default)]
pub struct AcceptAll;

impl MessageValidator for AcceptAll {
    fn validate(&self, _: Topic, _: &PeerId, _: &[u8]) -> Validation {
        Validation::Accept
    }
}

/// The checks this crate makes before the application's: an empty message
/// or one over its topic's limit is rejected.
pub fn precheck(topic: Topic, data: &[u8]) -> Option<Validation> {
    if data.is_empty() || data.len() > topic.max_message_bytes() {
        Some(Validation::Reject)
    } else {
        None
    }
}

/// Run [`precheck`], then the application's validator.
pub fn validate(validator: &dyn MessageValidator, topic: Topic, source: &PeerId, data: &[u8]) -> Validation {
    precheck(topic, data).unwrap_or_else(|| validator.validate(topic, source, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_limits_apply_before_the_callback() {
        let peer = PeerId::random();
        let never = |_: Topic, _: &PeerId, _: &[u8]| -> Validation { panic!("callback must not run") };
        assert_eq!(validate(&never, Topic::Votes, &peer, &[]), Validation::Reject);
        assert_eq!(validate(&never, Topic::Votes, &peer, &[0u8; 257]), Validation::Reject);
        assert_eq!(validate(&AcceptAll, Topic::Votes, &peer, &[0u8; 256]), Validation::Accept);
        assert_eq!(validate(&AcceptAll, Topic::Certs, &peer, &vec![0u8; 64 * 1024]), Validation::Accept);
    }

    #[test]
    fn closures_are_validators() {
        let peer = PeerId::random();
        let v = |t: Topic, _: &PeerId, d: &[u8]| {
            if t == Topic::Grants && d[0] == 0xff {
                Validation::Reject
            } else {
                Validation::Ignore
            }
        };
        assert_eq!(validate(&v, Topic::Grants, &peer, &[0xff]), Validation::Reject);
        assert_eq!(validate(&v, Topic::Grants, &peer, &[0x00]), Validation::Ignore);
        assert_eq!(MessageAcceptance::from(Validation::Ignore), MessageAcceptance::Ignore);
    }
}
