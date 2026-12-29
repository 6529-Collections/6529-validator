//! D130's peer queries ([`HistoryPeers`], ARCHITECTURE.md §2.9): what peers
//! serve for a recent cycle (certificates, their rosters, CycleReports), and
//! the history bundle the agreement names, page by page.
//!
//! **Pages.** A `sync/history` page holds the bundle's bytes for leaves
//! `fromLeaf .. fromLeaf + maxLeaves` (fewer only on the last page): the
//! first page starts with the bundle's header. The checked download
//! accepts pages with or without the trailing hash, validating the whole
//! bundle either way. The client asks for `fromLeaf = k x
//! maxLeaves`, page after page, until `more` is false; the data source
//! decodes and checks the whole bundle (its hash, then its leaves against
//! the agreed `historyRoot`), so a peer can withhold a bundle but not
//! falsify one.
//!
//! **Who served it** (D156, for transparency): the peers that served a
//! certificate of a cycle, and the one that served the bundle, with their
//! account statements. This client reads no addresses: each is "location
//! unknown" here (node-net's client, which `validator run` wires in, says
//! where each is).

use node_api::ports::{HistoryPeers, HistorySource, HistoryStop, Network, PeerRef, LOCATION_UNKNOWN};
use node_api::sync::{ObjectQuery, SyncAnswer, SyncRequest, HISTORY_PAGE_LEAVES_MAX};
use node_api::{PortError, B32};
use protocol::ce::TopLevel;
use protocol::messages::{Certificate, CycleReport, History, Roster};
use protocol::reports::Served;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub use node_api::sync::HISTORY_BUNDLE_MAX_BYTES as BUNDLE_MAX_BYTES;

/// [`HistoryPeers`] over the node's [`Network`].
pub struct PeersHistory {
    net: Arc<dyn Network>,
    timeout: Duration,
    /// While a bundle downloads: the leaves taken so far and the history's leaf
    /// count ([`HistoryPeers::bundle_progress`]).
    progress: Mutex<Option<(u64, u64)>>,
    /// Per cycle asked (the last few), the peers that served a certificate
    /// of it (D156).
    served_by_day: Mutex<BTreeMap<u32, Vec<PeerRef>>>,
    /// The peer the last bundle came from.
    bundle_from: Mutex<Option<PeerRef>>,
    /// The running walk's stop ([`HistoryPeers::stop_when`]): a round ends
    /// at its next wait, a download before its next page, once it says true.
    stop: Mutex<Option<HistoryStop>>,
}

/// The words a round or download ends with when its walk was given up.
pub const GIVEN_UP: &str = "the walk was given up, so this ended at its next wait";

/// How long a round waits for answers at a time before it looks at the
/// walk's stop again.
const STOP_LOOK_EVERY: Duration = Duration::from_millis(500);

impl std::fmt::Debug for PeersHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PeersHistory")
    }
}

impl PeersHistory {
    /// Asks through `net`, each request waiting at most `timeout`.
    pub fn new(net: Arc<dyn Network>, timeout: Duration) -> Self {
        PeersHistory {
            net,
            timeout,
            progress: Mutex::new(None),
            served_by_day: Mutex::default(),
            bundle_from: Mutex::default(),
            stop: Mutex::default(),
        }
    }

    /// What one peer serves for `day`; only its certificates when none is
    /// FINAL (as node-net's `HistoryClient::served_by`: only a FINAL
    /// certificate counts for the history and the lease).
    ///
    /// # Errors
    ///
    /// The peer did not answer.
    pub fn served_by(&self, p: &PeerRef, day: u32) -> Result<Served, PortError> {
        served_from(&*self.net, self.timeout, p, day)
    }

    /// Whether the running walk was given up ([`HistoryPeers::stop_when`]).
    fn stopped(&self) -> bool {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).clone();
        stop.is_some_and(|s| s())
    }
}

fn objects(net: &dyn Network, timeout: Duration, p: &PeerRef, q: ObjectQuery) -> Result<Vec<Vec<u8>>, PortError> {
    match net.request(p, &SyncRequest::Objects(q), timeout)? {
        SyncAnswer::Objects(o) => Ok(o),
        SyncAnswer::Refused(_) => Ok(vec![]),
        a => Err(PortError::Invalid(format!("an answer of another kind: {a:?}"))),
    }
}

/// [`PeersHistory::served_by`] over `net`, each request waiting at most
/// `timeout`.
fn served_from(net: &dyn Network, timeout: Duration, p: &PeerRef, day: u32) -> Result<Served, PortError> {
    let certificates: Vec<Certificate> = objects(net, timeout, p, ObjectQuery::Certificates(day))?
        .iter()
        .filter_map(|ce| Certificate::decode(ce).ok())
        .filter(|c| c.cycle_day == day)
        .collect();
    if !certificates.iter().any(|c| c.has(protocol::messages::flags::FINAL)) {
        return Ok(Served { rosters: vec![], certificates, reports: vec![] });
    }
    let reports: Vec<CycleReport> = objects(net, timeout, p, ObjectQuery::CycleReports(day))?
        .iter()
        .filter_map(|ce| CycleReport::decode(ce).ok())
        .filter(|r| r.cycle_day == day)
        .collect();
    let roots: BTreeSet<B32> = certificates.iter().map(|c| c.roster_root).collect();
    let mut rosters = Vec::new();
    for root in roots {
        for ce in objects(net, timeout, p, ObjectQuery::Roster(root))? {
            if let Some(r) = roster_for_day(&ce, root, day, &certificates) {
                rosters.push(r);
            }
        }
    }
    Ok(Served { rosters, certificates, reports })
}

/// A served Roster object as the roster of `day` that `root` names. A
/// roster's root commits to its entries alone, and a node that built the
/// same entries on two days serves the first day's object for that root
/// (the sim's equal accounts did, and so does a quiet devnet). The roster of
/// `day` is those entries, with the day and the weight basis of the
/// certificate of `day` that names the root: neither is in the root, and a
/// certificate is checked against its entries and keys. `None` when the
/// object does not decode or hashes to another root.
pub fn roster_for_day(ce: &[u8], root: B32, day: u32, certificates: &[Certificate]) -> Option<Roster> {
    let mut r = Roster::decode(ce).ok()?;
    if !r.root().is_ok_and(|(x, _)| x == root) {
        return None;
    }
    if r.cycle_day != day {
        r.cycle_day = day;
        if let Some(c) = certificates.iter().find(|c| c.cycle_day == day && c.roster_root == root) {
            r.weight_basis = c.weight_basis;
        }
    }
    Some(r)
}

/// The roster of `day` this node stored: the Roster object its record's
/// certificate names, read back from the store as `day`'s roster (P53
/// §13.1, "Whose fault": the node's own roster for a day it was live; B105).
/// `record` is the day's record when the caller holds it, else it is read
/// from the store. `None` without a record, its certificate or the object,
/// or when the object hashes to another root.
///
/// A roster's root commits to its entries alone, so the store keeps one
/// object for days whose entries are equal, labelled with the first of
/// them: as in [`roster_for_day`], it is `day`'s roster with the day and the
/// weight basis of the record's certificate.
pub(crate) fn stored_roster(
    store: &dyn node_api::Store,
    day: u32,
    record: Option<node_api::status::CycleRecord>,
) -> Option<Roster> {
    let record = match record {
        Some(r) => r,
        None => store.cycle(day).ok().flatten()?,
    };
    let cert = record.certificate?;
    let root = node_api::hex::parse32(&cert.roster_root).ok()?;
    let mut r = Roster::decode(&store.roster(&root).ok().flatten()?).ok()?;
    if !r.root().is_ok_and(|(x, _)| x == root) {
        return None;
    }
    if r.cycle_day != day {
        r.cycle_day = day;
        if let Ok(basis) = node_api::hex::parse32(&cert.weight_basis) {
            r.weight_basis = basis;
        }
    }
    Some(r)
}

/// Peers asked for one cycle, at most (as node-net's `HistoryClient`).
pub const ASK_MAX: usize = 8;

impl HistoryPeers for PeersHistory {
    /// Asks up to [`ASK_MAX`] connected peers. A peer that does not answer
    /// counts as serving nothing (P53 §11.4, conformance I15): the strict
    /// majority `protocol::reports::agreed_history` takes is of the peers
    /// asked, not of those that answered.
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        // At least one: with a checkpoint (D156) one peer is enough, and
        // the caller asks for more without one.
        let need = peers.max(1);
        let all = self.net.peers();
        if all.len() < need {
            return Err(PortError::Unavailable(format!("{} peers connected, {need} needed", all.len())));
        }
        // The peers are asked at once, each on its own thread: over Tor one
        // round trip takes seconds, and asked in turn they took minutes. A
        // walk given up ends the round at its next look at the stop; the
        // threads then end by their requests' timeout.
        let ask: Vec<&PeerRef> = all.iter().take(ASK_MAX.max(need)).collect();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut left = 0usize;
        for (i, p) in ask.iter().enumerate() {
            let (net, p, timeout, tx) = (self.net.clone(), (*p).clone(), self.timeout, tx.clone());
            let spawned = std::thread::Builder::new().name("history-ask".into()).spawn(move || {
                let _ = tx.send((i, served_from(&*net, timeout, &p, day)));
            });
            left += usize::from(spawned.is_ok());
        }
        drop(tx);
        // A peer whose thread could not start, or that never answers, serves
        // nothing.
        let mut answers: Vec<Result<Served, PortError>> =
            (0..ask.len()).map(|_| Err(PortError::Io("a history request failed".into()))).collect();
        while left > 0 {
            if self.stopped() {
                return Err(PortError::Unavailable(GIVEN_UP.into()));
            }
            match rx.recv_timeout(STOP_LOOK_EVERY) {
                Ok((i, a)) => {
                    answers[i] = a;
                    left -= 1;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        let mut out = Vec::new();
        let mut answered = 0;
        let mut serving = Vec::new();
        for (p, a) in ask.iter().zip(answers) {
            match a {
                Ok(s) => {
                    answered += 1;
                    if !s.certificates.is_empty() {
                        serving.push((*p).clone());
                    }
                    out.push(s);
                }
                Err(_) => out.push(Served::default()),
            }
        }
        {
            let mut by_day = self.served_by_day.lock().unwrap_or_else(|p| p.into_inner());
            by_day.insert(day, serving);
            while by_day.len() > 16 {
                by_day.pop_first();
            }
        }
        if answered < need {
            return Err(PortError::Unavailable(format!("{answered} peers answered, {need} needed")));
        }
        Ok(out)
    }

    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        self.checked_bundle(history, &|_| Ok(()))
    }

    fn checked_bundle(
        &self,
        history: &History,
        check: &dyn Fn(&[u8]) -> Result<(), PortError>,
    ) -> Result<Vec<u8>, PortError> {
        node_api::sync::check_history_count(history.count)?;
        let mut last = PortError::Unavailable("no peer serves the bundle".into());
        *self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let mut tried = BTreeSet::new();
        for p in self.net.peers() {
            if self.stopped() {
                last = PortError::Unavailable(GIVEN_UP.into());
                break;
            }
            if !tried.insert(p.clone()) {
                continue;
            }
            self.set_progress(Some((0, history.count)));
            let mut bytes = match self.bundle_from(&p, history) {
                Ok(bytes) => bytes,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            let mut result = check(&bytes);
            // Current sync pages omit the trailer. Only try completing
            // that encoding for a content error, within the same cap.
            if matches!(result, Err(PortError::Invalid(_)))
                && bytes.starts_with(b"6529HB\x00\x01")
                && bytes.len() <= BUNDLE_MAX_BYTES - 32
            {
                let hash = keys::keccak256(&bytes);
                result = node_api::sync::append_history_page(&mut bytes, &hash, 0).and_then(|()| check(&bytes));
            }
            match result {
                Ok(()) => {
                    self.set_progress(None);
                    *self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()) = Some(p);
                    return Ok(bytes);
                }
                Err(e @ PortError::Invalid(_)) => last = e,
                Err(e) => {
                    last = e;
                    break;
                }
            }
        }
        self.set_progress(None);
        Err(last)
    }

    fn bundle_progress(&self) -> Option<(u64, u64)> {
        *self.progress.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn stop_when(&self, stop: Option<HistoryStop>) {
        *self.stop.lock().unwrap_or_else(|e| e.into_inner()) = stop;
    }

    fn sources(&self, day: u32) -> Vec<HistorySource> {
        let mut peers =
            self.served_by_day.lock().unwrap_or_else(|p| p.into_inner()).get(&day).cloned().unwrap_or_default();
        let bundle = self.bundle_from.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(b) = bundle.filter(|b| !peers.contains(b)) {
            peers.push(b);
        }
        peers
            .into_iter()
            .map(|p| {
                let statements = match self.net.request(&p, &SyncRequest::Objects(ObjectQuery::PeerKeys), self.timeout)
                {
                    Ok(SyncAnswer::Objects(o)) => Some(o),
                    _ => None,
                };
                HistorySource { peer: p, location: LOCATION_UNKNOWN.to_string(), statements }
            })
            .collect()
    }
}

impl PeersHistory {
    fn set_progress(&self, p: Option<(u64, u64)>) {
        *self.progress.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    fn bundle_from(&self, p: &PeerRef, history: &History) -> Result<Vec<u8>, PortError> {
        let m = u64::from(HISTORY_PAGE_LEAVES_MAX);
        let mut out = Vec::new();
        let mut from = 0u64;
        loop {
            if self.stopped() {
                return Err(PortError::Unavailable(GIVEN_UP.into()));
            }
            let req = SyncRequest::History {
                history_root: history.root,
                history_count: history.count,
                from_leaf: from,
                max_leaves: HISTORY_PAGE_LEAVES_MAX,
            };
            match self.net.request(p, &req, self.timeout)? {
                SyncAnswer::History { from_leaf, entries, more } => {
                    if from_leaf != from {
                        return Err(PortError::Invalid(format!("a page from leaf {from_leaf}, {from} asked")));
                    }
                    // A missing trailer is added only during the checked download.
                    node_api::sync::append_history_page(&mut out, &entries, 0)?;
                    if !more {
                        return Ok(out);
                    }
                    from += m;
                    self.set_progress(Some((from.min(history.count), history.count)));
                    if from >= history.count {
                        return Err(PortError::Invalid("more pages than leaves".into()));
                    }
                }
                SyncAnswer::Refused(r) => return Err(PortError::Unavailable(format!("refused: {r:?}"))),
                a => return Err(PortError::Invalid(format!("an answer of another kind: {a:?}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::{NetEvent, NetStatus, TopicKind};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    /// Non-history requests hold for their whole timeout and then fail.
    /// Serve a supplied single-page history or a page with more to come.
    struct Hung {
        asked: Mutex<Vec<String>>,
        pages: Option<[Vec<u8>; 2]>,
    }

    impl Network for Hung {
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
        fn request(&self, p: &PeerRef, r: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
            self.asked.lock().unwrap().push(p.0.clone());
            if let SyncRequest::History { from_leaf, .. } = r {
                if let Some(pages) = &self.pages {
                    let entries = pages[usize::from(p.0 == "b")].clone();
                    return Ok(SyncAnswer::History { from_leaf: *from_leaf, entries, more: false });
                }
                return Ok(SyncAnswer::History { from_leaf: *from_leaf, entries: vec![0; 8], more: true });
            }
            std::thread::sleep(timeout);
            Err(PortError::Unavailable("timeout".into()))
        }
        fn peers(&self) -> Vec<PeerRef> {
            vec![PeerRef("a".into()), PeerRef("b".into())]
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
    fn an_impossible_history_count_is_rejected_before_requesting_pages() {
        let net = Arc::new(Hung { asked: Mutex::default(), pages: None });
        let h = PeersHistory::new(net.clone(), Duration::from_secs(1));
        let history = History { root: [7; 32], count: u64::MAX };
        assert!(matches!(h.bundle(&history), Err(PortError::Invalid(_))));
        assert!(net.asked.lock().unwrap().is_empty());
        assert_eq!(h.bundle_progress(), None);
    }

    #[test]
    fn both_clients_retry_one_complete_source_against_the_agreed_leaves() {
        use crate::testnode::Idle;
        use node_api::DataSource;

        let start = eth::contracts::HISTORY_START;
        let fixture = |value: u8| eth::history::HistoryBundle {
            start,
            start_parent_hash: [1; 32].into(),
            through: start + 1,
            through_hash: [2; 32].into(),
            through_timestamp: 101,
            logs: vec![eth::IngestedLog {
                block_number: start,
                block_hash: [3; 32].into(),
                block_timestamp: 100,
                tx_index: 0,
                tx_hash: [4; 32].into(),
                log_index: 0,
                address: eth::contracts::GRADIENTS.address,
                topics: vec![],
                data: vec![value].into(),
            }],
        };
        let current = fixture(2);
        let commitment = current.commitment().unwrap();
        let history = History { root: commitment.root.0, count: commitment.count };
        // Another cutoff with the exact same leaves is valid on import.
        let header = node_api::types::CycleHeader {
            cycle_day: 1,
            boundary: 86_400,
            tdh_rule_id: [0; 32],
            cutoff_number: start + 2,
            cutoff_hash: [5; 32],
            cutoff_timestamp: 102,
            wallet_root: [0; 32],
            wallet_count: 0,
            identity_count: 0,
            total_tdh: 0,
            token_root: [0; 32],
            token_count: 0,
        };
        let check = |bytes: &[u8]| Idle.check_history_bundle(&history, &header, bytes);
        let mut pages = [fixture(1).encode(), current.encode()];
        assert!(matches!(check(&pages[0]), Err(PortError::Invalid(_))));
        for bytes in &mut pages {
            bytes.truncate(bytes.len() - 32);
        }
        let net = Arc::new(Hung { asked: Mutex::default(), pages: Some(pages) });
        let primary = node_net::HistoryClient::new(net.clone(), &[]);
        let fallback = PeersHistory::new(net.clone(), Duration::from_secs(1));
        let clients: [&dyn HistoryPeers; 2] = [&primary, &fallback];
        for client in clients {
            assert_eq!(client.checked_bundle(&history, &check).unwrap(), current.encode());
            assert_eq!(*net.asked.lock().unwrap(), ["a", "b"]);
            net.asked.lock().unwrap().clear();
            assert_eq!(client.bundle_progress(), None);
        }
        assert_eq!(*fallback.bundle_from.lock().unwrap(), Some(PeerRef("b".into())));
    }

    /// rc.26: a walk the node gave up ends this client's round at its next
    /// look at the stop, though the requests out still hold to their
    /// timeout, and its download before the next page. Without a stop, or
    /// once it is cleared, nothing changes.
    #[test]
    fn a_given_up_walk_ends_the_round_and_the_download_at_the_next_wait() {
        let net = Arc::new(Hung { asked: Mutex::default(), pages: None });
        let h = PeersHistory::new(net.clone(), Duration::from_secs(30));
        let given_up = Arc::new(AtomicBool::new(false));
        let flag = given_up.clone();
        h.stop_when(Some(Arc::new(move || flag.load(Ordering::SeqCst))));
        let t = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                given_up.store(true, Ordering::SeqCst);
            });
            let r = h.served(20_745, 1);
            assert!(matches!(&r, Err(PortError::Unavailable(e)) if e == GIVEN_UP), "{r:?}");
        });
        assert!(t.elapsed() < Duration::from_secs(5), "not the requests' timeout: {:?}", t.elapsed());
        // The download: given up, it asks for no page.
        net.asked.lock().unwrap().clear();
        let history = protocol::messages::History { root: [7; 32], count: 100_000 };
        let r = h.bundle(&history);
        assert!(matches!(&r, Err(PortError::Unavailable(e)) if e == GIVEN_UP), "{:?}", r.map(|b| b.len()));
        assert!(net.asked.lock().unwrap().is_empty(), "no page after the stop");
        assert_eq!(h.bundle_progress(), None);
        // Cleared at the walk's end: the stop no longer counts.
        h.stop_when(None);
        assert!(!h.stopped());
    }
}
