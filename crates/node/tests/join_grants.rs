//! A joiner proves the checkpoint certificate's signers with grants
//! (rc.26). On 22 Nov an Arm joiner refused its checkpoint's certificate
//! eleven times, saying "no peer served a final STRONG certificate ... on
//! the checkpoint's roster", and 11 minutes later verified the same
//! certificate from its own grant book. Its walk started from an empty
//! book, took each chunk of grants from the first peer that answered,
//! whose own book could be short (TRIAGE-21NOV F), and kept none while it
//! had no finalized Ethereum block. Now the walk starts from the node's own
//! book, asks the next peer when an answer lacks grants, and says which
//! check failed.

mod common;

use common::*;
use node_api::ports::{InboundValidator, NetEvent, NetStatus, Network, PeerRef, SyncServer, TopicKind};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::PortError;
use protocol::messages::boundary;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The grant answers a joiner got: the peer, and how many grants it sent.
type Answers = Arc<Mutex<Vec<(PeerRef, usize)>>>;

/// A joiner's network whose `short` peers hold none of the grants asked
/// for: their answers come, empty.
struct ShortBooks {
    inner: Arc<dyn Network>,
    short: Vec<PeerRef>,
    answers: Answers,
}

impl Network for ShortBooks {
    fn start(&self, v: Arc<dyn InboundValidator>, s: Arc<dyn SyncServer>) -> Result<(), PortError> {
        self.inner.start(v, s)
    }
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        self.inner.publish(topic, ce)
    }
    fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        let a = self.inner.request(p, r, timeout)?;
        match (r, a) {
            (SyncRequest::Grants(_), SyncAnswer::Grants(list)) => {
                let list = if self.short.contains(p) { vec![] } else { list };
                self.answers.lock().unwrap().push((p.clone(), list.len()));
                Ok(SyncAnswer::Grants(list))
            }
            (_, a) => Ok(a),
        }
    }
    fn peers(&self) -> Vec<PeerRef> {
        self.inner.peers()
    }
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        self.inner.next_event(max_wait)
    }
    fn status(&self) -> NetStatus {
        self.inner.status()
    }
    fn shutdown(&self) {
        self.inner.shutdown()
    }
}

/// Node `i`'s view of cycle `day` as a history checkpoint, as the release
/// pipeline reads it from its own node (`history_join.rs`).
fn checkpoint_of(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    let cert = r.certificate.as_ref().expect("a certificate");
    format!(
        "{day}:{}:{}:{}:{}:{}",
        r.header.as_ref().unwrap().cutoff_number,
        r.history_root.as_ref().unwrap(),
        r.history_count.unwrap(),
        r.cycle_root.as_ref().unwrap(),
        cert.roster_root
    )
}

/// How the joiner, node 3, starts.
struct Joiner {
    /// It holds the network's grants from the start (else none).
    grants: bool,
    /// Its data source has no finalized block yet.
    unanchored: bool,
    /// The peers whose grant answers are empty.
    short: Vec<usize>,
}

/// A network whose node 3 joins at `D0 + 2` from a checkpoint of `D0 + 1`,
/// as `j` says; the grant answers it got.
fn joiner(tag: &str, j: Joiner) -> (Sim, Answers) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    specs[3].no_grants = !j.grants;
    specs[3].unanchored.store(j.unanchored, Ordering::SeqCst);
    let answers: Answers = Arc::default();
    let (seen, short) = (answers.clone(), j.short.iter().map(|i| peer(*i)).collect::<Vec<_>>());
    specs[3].wrap_net = Some(Arc::new(move |inner: Arc<dyn Network>| {
        Arc::new(ShortBooks { inner, short: short.clone(), answers: seen.clone() }) as Arc<dyn Network>
    }));
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    sim.run_until(boundary(D0 + 2) + 600, 600);
    let cp = checkpoint_of(&sim, 0, D0 + 1);
    sim.specs[3].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    sim.start(3);
    (sim, answers)
}

fn holds_history(sim: &Sim) -> bool {
    matches!(*sim.joined[3].lock().unwrap(), Some((d, _)) if d == D0 + 1)
}

fn note(sim: &Sim) -> String {
    sim.node(3).status_api().status().data.history_note.unwrap_or_default()
}

/// The first peer asked holds none of the grants: the walk asks the next,
/// and takes the history at its first attempt.
#[test]
fn a_peer_with_a_short_grant_book_answering_first_brings_the_next_peers_answer() {
    let (mut sim, answers) = joiner("grants-short-first", Joiner { grants: false, unanchored: false, short: vec![0] });
    sim.run_until(boundary(D0 + 2) + 600 + 120, 30);
    assert!(holds_history(&sim), "{}", note(&sim));
    let a = answers.lock().unwrap().clone();
    assert_eq!(a.first().map(|(p, n)| (p.clone(), *n)), Some((peer(0), 0)), "peer 0 answered first, empty: {a:?}");
    assert!(a.iter().any(|(p, n)| *p != peer(0) && *n > 0), "another peer sent the grants: {a:?}");
}

/// Every peer's book is short, and the joiner holds the grants itself: it
/// proves the signers from its own book, as the chain at connect does.
#[test]
fn a_joiner_proves_the_signers_from_its_own_grant_book() {
    let (mut sim, _) = joiner("grants-own-book", Joiner { grants: true, unanchored: false, short: vec![0, 1, 2] });
    sim.run_until(boundary(D0 + 2) + 600 + 120, 30);
    assert!(holds_history(&sim), "{}", note(&sim));
}

/// Every peer's book is short and the joiner holds no grant: it says the
/// peers served the certificate and which check failed, not that no peer
/// served one.
#[test]
fn a_refusal_for_want_of_grants_says_so() {
    let (mut sim, _) = joiner("grants-none", Joiner { grants: false, unanchored: false, short: vec![0, 1, 2] });
    sim.run_until(boundary(D0 + 2) + 600 + 300, 30);
    assert!(!holds_history(&sim));
    let n = note(&sim);
    let served = format!("cycle {}: ", D0 + 1);
    assert!(
        n.contains(&served) && n.contains(" of the 3 peers asked served its certificate on the checkpoint's roster"),
        "{n}"
    );
    assert!(n.contains("and none verified here: the grants of "), "{n}");
    assert!(n.contains("keys that signed it are not held here, and the peers asked didn't send them"), "{n}");
    assert!(!n.contains("no peer served"), "{n}");
}

/// No finalized Ethereum block yet: no grant can be kept, and the joiner
/// says so; once it has one, the next attempt takes the history.
#[test]
fn a_joiner_with_no_finalized_block_yet_says_so_and_takes_the_history_once_it_has_one() {
    let (mut sim, _) = joiner("grants-unanchored", Joiner { grants: false, unanchored: true, short: vec![] });
    sim.run_until(boundary(D0 + 2) + 600 + 300, 30);
    assert!(!holds_history(&sim));
    let n = note(&sim);
    assert!(n.contains("none verified here: this validator has no finalized Ethereum block yet"), "{n}");
    sim.specs[3].unanchored.store(false, Ordering::SeqCst);
    sim.run_until(boundary(D0 + 2) + 600 + 1_800, 30);
    assert!(holds_history(&sim), "{}", note(&sim));
}
