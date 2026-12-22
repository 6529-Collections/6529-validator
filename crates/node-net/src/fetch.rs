//! Sync requests the node makes often, over any [`Network`]: every page of
//! a cycle's votes (anti-entropy at `close_D`, P53 §8.3).

use node_api::ports::{Network, PeerRef};
pub use node_api::sync::VOTE_PAGES_MAX;
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::PortError;
use std::time::Duration;

/// Every vote `peer` holds for `day`, page after page (CE `Vote` each,
/// unchecked: the node judges them as it judges gossip).
///
/// # Errors
///
/// The peer did not answer, refused, answered another kind, sent a cursor
/// that does not move forward, or more pages than a roster can fill.
pub fn all_votes(net: &dyn Network, peer: &PeerRef, day: u32, timeout: Duration) -> Result<Vec<Vec<u8>>, PortError> {
    let mut out = Vec::new();
    let mut after = None;
    for _ in 0..VOTE_PAGES_MAX {
        match net.request(peer, &SyncRequest::Votes { cycle_day: day, after }, timeout)? {
            SyncAnswer::Votes { votes, more, next_after, .. } => {
                out.extend(votes);
                if !more {
                    return Ok(out);
                }
                if next_after.is_none() || next_after <= after {
                    return Err(PortError::Invalid(format!("peer {}: a votes cursor that does not advance", peer.0)));
                }
                after = next_after;
            }
            SyncAnswer::Refused(r) => return Err(PortError::Unavailable(format!("peer {} refused: {r:?}", peer.0))),
            _ => return Err(PortError::Invalid(format!("peer {}: an answer of another kind", peer.0))),
        }
    }
    Err(PortError::Invalid(format!("peer {}: more vote pages than a roster can fill", peer.0)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::{NetEvent, NetStatus, TopicKind};
    use std::sync::{Arc, Mutex};

    /// Pages of two votes over `n` votes; `stuck` repeats the first cursor.
    struct Paged {
        n: u8,
        stuck: bool,
        asked: Mutex<Vec<Option<[u8; 32]>>>,
    }

    impl Network for Paged {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, _: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            let SyncRequest::Votes { cycle_day, after } = r else { unreachable!() };
            self.asked.lock().unwrap().push(*after);
            let from = if self.stuck { 1 } else { after.map_or(1, |a| a[0] + 1) };
            let keys: Vec<u8> = (from..=self.n).take(2).collect();
            let more = keys.last().is_some_and(|k| *k < self.n);
            Ok(SyncAnswer::Votes {
                cycle_day: *cycle_day,
                votes: keys.iter().map(|k| vec![*k]).collect(),
                more,
                next_after: more.then(|| [*keys.last().unwrap(); 32]),
            })
        }
        fn peers(&self) -> Vec<PeerRef> {
            vec![]
        }
        fn next_event(&self, _: Duration) -> Option<NetEvent> {
            None
        }
        fn status(&self) -> NetStatus {
            NetStatus::default()
        }
        fn shutdown(&self) {}
    }

    #[test]
    fn every_page_is_taken_and_a_stuck_cursor_is_refused() {
        let p = PeerRef("peer".into());
        let net = Paged { n: 5, stuck: false, asked: Mutex::default() };
        let votes = all_votes(&net, &p, 9, Duration::from_secs(1)).unwrap();
        assert_eq!(votes, (1..=5u8).map(|k| vec![k]).collect::<Vec<_>>());
        assert_eq!(net.asked.lock().unwrap().as_slice(), &[None, Some([2; 32]), Some([4; 32])]);
        let stuck = Paged { n: 5, stuck: true, asked: Mutex::default() };
        assert!(all_votes(&stuck, &p, 9, Duration::from_secs(1)).is_err());
        assert_eq!(stuck.asked.lock().unwrap().len(), 2);
        const { assert!(VOTE_PAGES_MAX >= 2) };
    }
}
