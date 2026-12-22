//! B101: the parts of D130's walk (ARCHITECTURE.md §2.9) that ask many
//! peers, or many days, at once. Through Tor a request is a round trip of
//! seconds, and the rc.6 home joiner took 12.6 minutes for the signers of
//! the eight days before the agreed one, asked one day after another
//! (5 seconds without Tor), and waited a minute at a time for a peer that
//! did not answer the grants of a roster.

use node_api::ports::{HistoryPeers, Network, PeerRef};
use node_api::sync::{SyncAnswer, SyncRequest};
use protocol::reports::Served;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What peers serve of the certificates and rosters of each of `days`
/// ([`HistoryPeers::signers`]), every day asked at once; a day too few
/// peers answered for is an empty answer, as one asked alone was.
pub(crate) fn signers_of(hp: &dyn HistoryPeers, days: &[u32], peers: usize) -> Vec<(u32, Vec<Served>)> {
    std::thread::scope(|scope| {
        let handles: Vec<_> =
            days.iter().map(|&d| (d, scope.spawn(move || hp.signers(d, peers).unwrap_or_default()))).collect();
        handles.into_iter().map(|(d, h)| (d, h.join().unwrap_or_default())).collect()
    })
}

/// Asks the peers `peers` gives for `request`, the first one first, each
/// waiting at most `timeout`, and hands each answer to `each` as it comes;
/// at most `max` peers. The next peer is asked as well when the ones asked
/// so far have failed, have answered without all that `each` wants, or
/// have not answered within `hedge`; a request still running goes on, and
/// its answer counts when it comes. `peers` is read again for each next
/// peer, so one that connected meanwhile is asked too (rc.7's home joiner:
/// its one peer went silent during a rollout while others connected).
/// Ends once `each` says it has all it wants, every peer asked answered or
/// failed with none left to ask, or `timeout` has passed since the last was
/// asked. A peer that answers at once is the only one asked (security
/// re-review N1, 4: a chunk of grants is asked of one peer, not three).
pub(crate) fn ask_hedged(
    net: &Arc<dyn Network>,
    peers: &dyn Fn() -> Vec<PeerRef>,
    max: usize,
    request: &SyncRequest,
    timeout: Duration,
    hedge: Duration,
    mut each: impl FnMut(SyncAnswer) -> bool,
) {
    let (tx, rx) = std::sync::mpsc::channel();
    let ask = |p: &PeerRef| {
        let (net, p, request, tx) = (net.clone(), p.clone(), request.clone(), tx.clone());
        std::thread::Builder::new()
            .name("walk-ask".into())
            .spawn(move || {
                let _ = tx.send(net.request(&p, &request, timeout));
            })
            .is_ok()
    };
    let mut asked: Vec<PeerRef> = Vec::new();
    let next = |asked: &mut Vec<PeerRef>| -> Option<PeerRef> {
        if asked.len() >= max {
            return None;
        }
        let p = peers().into_iter().find(|p| !asked.contains(p))?;
        asked.push(p.clone());
        Some(p)
    };
    let mut running = 0usize;
    let mut end = Instant::now() + timeout;
    loop {
        if running == 0 {
            let Some(p) = next(&mut asked) else { return };
            running += usize::from(ask(&p));
            end = Instant::now() + timeout;
            continue;
        }
        let now = Instant::now();
        if now >= end {
            return;
        }
        match rx.recv_timeout(hedge.min(end.saturating_duration_since(now))) {
            Ok(r) => {
                running -= 1;
                if let Ok(answer) = r {
                    if each(answer) {
                        return;
                    }
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                // Slow: the next peer as well.
                if let Some(p) = next(&mut asked) {
                    running += usize::from(ask(&p));
                    end = Instant::now() + timeout;
                }
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::{NetEvent, NetStatus, TopicKind};
    use node_api::PortError;
    use std::sync::Mutex;

    /// Answers after a delay per peer; `silent` peers never answer within
    /// the timeout.
    struct Slow {
        peers: Vec<PeerRef>,
        delay: Duration,
        silent: Vec<PeerRef>,
        asked: Mutex<Vec<PeerRef>>,
    }

    impl Network for Slow {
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
        fn request(&self, p: &PeerRef, _: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
            self.asked.lock().unwrap().push(p.clone());
            if self.silent.contains(p) {
                std::thread::sleep(timeout);
                return Err(PortError::Unavailable("timeout".into()));
            }
            std::thread::sleep(self.delay);
            Ok(SyncAnswer::Grants(vec![p.0.as_bytes().to_vec()]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.peers.clone()
        }
        fn next_event(&self, _: Duration) -> Option<NetEvent> {
            None
        }
        fn status(&self) -> NetStatus {
            NetStatus::default()
        }
        fn shutdown(&self) {}
    }

    /// The rc.6 home joiner's grants: the first peer asked had stopped
    /// answering, and each request to it waited a minute. After the hedge
    /// wait the next peer is asked as well, and its answer taken; a peer
    /// that answers at once is the only one asked.
    #[test]
    fn a_silent_peer_holds_nobody_up() {
        let peers: Vec<PeerRef> = ["dead", "b", "c"].iter().map(|s| PeerRef((*s).into())).collect();
        let slow = Arc::new(Slow {
            peers: peers.clone(),
            delay: Duration::from_millis(20),
            silent: vec![peers[0].clone()],
            asked: Mutex::default(),
        });
        let net: Arc<dyn Network> = slow.clone();
        let req = SyncRequest::Grants(node_api::sync::GrantQuery::ByHash(vec![[1; 32]]));
        let t = Instant::now();
        let mut got = Vec::new();
        let all = || peers.clone();
        ask_hedged(&net, &all, 3, &req, Duration::from_secs(5), Duration::from_millis(200), |a| {
            got.push(a);
            true
        });
        assert!(t.elapsed() < Duration::from_secs(2), "the silent peer did not hold the answer up: {:?}", t.elapsed());
        assert_eq!(got, vec![SyncAnswer::Grants(vec![b"b".to_vec()])]);
        assert_eq!(*slow.asked.lock().unwrap(), peers[..2].to_vec(), "c was not asked");
        // A first peer that answers at once is the only one asked.
        slow.asked.lock().unwrap().clear();
        let quick = || peers[1..].to_vec();
        ask_hedged(&net, &quick, 3, &req, Duration::from_secs(5), Duration::from_millis(500), |_| true);
        assert_eq!(*slow.asked.lock().unwrap(), vec![peers[1].clone()]);
        // Wanting more: the next peer after each answer, and every answer.
        let mut n = 0;
        ask_hedged(&net, &quick, 3, &req, Duration::from_secs(5), Duration::from_millis(500), |_| {
            n += 1;
            false
        });
        assert_eq!(n, 2);
        // A peer that connects while the first is silent is asked after
        // the hedge wait: the list is read again.
        slow.asked.lock().unwrap().clear();
        let t = Instant::now();
        let growing = || if t.elapsed() < Duration::from_millis(100) { peers[..1].to_vec() } else { peers.clone() };
        let mut got = 0;
        ask_hedged(&net, &growing, 3, &req, Duration::from_secs(5), Duration::from_millis(300), |_| {
            got += 1;
            true
        });
        assert_eq!(got, 1);
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        assert_eq!(*slow.asked.lock().unwrap(), peers[..2].to_vec());
    }

    /// Days a slow client serves, each round taking `delay`.
    struct Days {
        delay: Duration,
        asked: Mutex<Vec<u32>>,
    }

    impl HistoryPeers for Days {
        fn served(&self, day: u32, _: usize) -> Result<Vec<Served>, PortError> {
            self.asked.lock().unwrap().push(day);
            std::thread::sleep(self.delay);
            if day.is_multiple_of(2) {
                Ok(vec![Served::default()])
            } else {
                Err(PortError::Unavailable("0 of the 1 asked answered".into()))
            }
        }
        fn bundle(&self, _: &protocol::messages::History) -> Result<Vec<u8>, PortError> {
            Err(PortError::Unavailable("no".into()))
        }
    }

    /// The eight days before the agreed one, asked at once: the time of one
    /// round, not of eight; a day with too few answers is an empty answer.
    #[test]
    fn the_days_before_the_agreed_one_are_asked_at_once() {
        let hp = Days { delay: Duration::from_millis(200), asked: Mutex::default() };
        let days: Vec<u32> = (100..108).collect();
        let t = Instant::now();
        let got = signers_of(&hp, &days, 1);
        assert!(t.elapsed() < Duration::from_millis(1_000), "{:?}", t.elapsed());
        assert_eq!(got.iter().map(|(d, _)| *d).collect::<Vec<_>>(), days, "in the order given");
        assert!(got.iter().all(|(d, s)| s.len() == usize::from(d.is_multiple_of(2))));
        assert_eq!(hp.asked.lock().unwrap().len(), 8);
    }
}
