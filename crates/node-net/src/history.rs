//! D130 for a joining node (P53 §11.4, `docs/node/ARCHITECTURE.md` section
//! 2.9): the history from the network's agreement.
//!
//! [`HistoryClient`] implements [`HistoryPeers`] over any [`Network`]:
//!
//! - **Which peers.** It asks the connected peers, the bootstrap nodes
//!   first, at most [`ASK_MAX`]; for each that does not answer, the next
//!   connected peer not asked yet, in the same round. A peer asked that does
//!   not answer counts as asked and not answered (and the host closes the
//!   connections of a peer whose requests keep failing, so it is dialed
//!   again). Who serves is not counted (D156): any peer may serve the
//!   history, and the node checks what it takes against its checkpoint
//!   (`protocol::checkpoint`). The caller says how many answers it needs:
//!   one with a checkpoint, two without (a devnet with none).
//! - **What they serve.** For a cycle: its certificates, the Roster object
//!   of each certificate's `rosterRoot`, and its CycleReports
//!   (`sync/objects`). Nothing is trusted: the node checks them against its
//!   checkpoint, or without one takes the roster and certificate a strict
//!   majority of the peers asked serve (`protocol::reports::agreed_history`),
//!   a STRONG root, and the `historyRoot` reported by keys holding more than
//!   two thirds of the weight.
//! - **The bundle.** `sync/history`, up to 8,192 leaves a page, from the
//!   peers in turn; a peer that fails is skipped for the rest. Each peer's
//!   pages follow how fast it answers ([`next_page_leaves`]): a page slower
//!   than [`PAGE_SLOW`] halves the next one asked of that peer, a page
//!   faster than [`PAGE_FAST`] doubles it back, so a page through a slow Tor
//!   circuit stays well within a request's time. The pages put together are
//!   `eth::HistoryBundle`'s encoding; the data source checks them against
//!   the agreed history. For import, a rejected download is retried
//!   from one peer at a time. No single peer is blamed for a mixed
//!   bundle. The data source still checks the input at import.
//! - **A walk given up.** Once the walk's stop says true
//!   ([`HistoryPeers::stop_when`]: the node gave the walk up after ten
//!   minutes with nothing new), a round ends at its next wait and a download
//!   before its next page, each with [`GIVEN_UP`]. A request already out
//!   still runs to its timeout.
//!
//! - **Who served it** (D156, for transparency only). The peers that
//!   served a certificate of the agreed cycle and those that served pages
//!   of the bundle, each with where it is ([`crate::location`], never its
//!   address) and its account statements (`sync/objects`, peer keys),
//!   which the node checks against the grants it holds
//!   (`protocol::peerkeys`). A peer that refuses the question (an older
//!   release) names no account.
//!
//! [`HistoryClient::find_agreement`] runs the whole agreement for the
//! newest cycles it is given and returns, with the agreed history, the
//! words the node shows its operator ("check it by eye").

use crate::hosts::BootstrapPeer;
use crate::NetParams;
use node_api::ports::{HistoryError, HistoryPeers, HistoryShort, HistorySource, HistoryStop, Network, PeerRef};
use node_api::sync::{
    GrantQuery, ObjectQuery, RefusedReason, SyncAnswer, SyncRequest, GRANTS_MAX, HISTORY_PAGE_LEAVES_MAX,
};
use node_api::{PortError, B32};
use protocol::ce::TopLevel;
use protocol::exclusion::ExclusionBook;
use protocol::grants::GrantBook;
use protocol::messages::{Certificate, CycleReport, Grant, History, Roster};
use protocol::reports::{agreed_history, AgreedHistory, Served, HISTORY_PEERS_MIN};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Peers asked for one cycle at first, at most.
pub const ASK_MAX: usize = 8;
/// Peers one round asks at most, those asked in place of slow or silent
/// ones included.
pub const ASK_ROUND_MAX: usize = 2 * ASK_MAX;
/// B101: how long a round waits for its first answers before it also asks
/// the connected peers it has not asked yet, those that connected since
/// it began among them; and, once it has the answers it needs, how long it
/// still waits for the others. Through Tor, an answer of a few objects
/// takes seconds. The rc.6 home joiner asked the one peer connected 16 s
/// after start; that peer stopped answering, and the round waited about 7
/// minutes while three more peers had connected 10 s later.
pub const FIRST_WAIT: Duration = Duration::from_secs(15);
/// Roster objects fetched per peer and cycle, at most (one per certificate's
/// `rosterRoot`; a cycle normally has one).
pub const ROSTERS_PER_PEER: usize = 4;
/// How long one sync request may take (real time; Tor is slow).
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
/// Rounds of busy answers from every peer before a bundle download gives
/// up for now.
pub const BUSY_ROUNDS_MAX: usize = 30;
/// The wait after a busy answer, and the base of the wait after a transport
/// failure (doubled each time).
pub const BUSY_WAIT: Duration = Duration::from_secs(2);
/// Transport failures in a row (a timeout, a dropped answer) after which a
/// peer is given up for the rest of a bundle.
pub const TRANSIENT_FAILURES_MAX: usize = 4;
/// Cycles whose serving peers are remembered for [`HistoryPeers::sources`].
const SERVED_DAYS_KEPT: usize = 16;
/// A page that took longer than this halves the leaves asked of its peer
/// next. A host gives a request 60 seconds (`p2p::provisional::
/// REQUEST_TIMEOUT`), and 8,192 of mainnet's leaves are about 2.6 MB: on
/// 2026-11-02 a page through live Tor, onion to onion, took 33 s on average
/// (132 MB in 28.5 minutes from one serving node).
pub const PAGE_SLOW: Duration = Duration::from_secs(20);
/// A page faster than this doubles the leaves asked of its peer next, up to
/// `HISTORY_PAGE_LEAVES_MAX`.
pub const PAGE_FAST: Duration = Duration::from_secs(5);
/// The fewest leaves a page asks for (about 160 KB of mainnet's).
pub const PAGE_LEAVES_MIN: u32 = 512;

/// The leaves to ask of a peer next, after a page of `leaves` that took
/// `took` (`None`: the request failed in transport, a timeout among them).
pub fn next_page_leaves(leaves: u32, took: Option<Duration>) -> u32 {
    match took {
        Some(t) if t < PAGE_FAST => leaves.saturating_mul(2).min(HISTORY_PAGE_LEAVES_MAX),
        Some(t) if t <= PAGE_SLOW => leaves,
        _ => (leaves / 2).max(PAGE_LEAVES_MIN),
    }
}

/// How long to leave a peer after it served `bytes` of history: half the
/// answer rate a host grants one peer
/// (`p2p::provisional::MAX_ANSWER_BYTES_PER_SEC_PER_PEER`), so a joiner
/// never asks one server for more than it will send.
pub fn pace(bytes: usize) -> Duration {
    let per_sec = (p2p::provisional::MAX_ANSWER_BYTES_PER_SEC_PER_PEER / 2).max(1);
    Duration::from_secs_f64(bytes as f64 / per_sec as f64)
}

/// A served Roster object as the roster of `day` that `root` names: a
/// roster's root commits to its entries alone, and a node that built the
/// same entries on two days serves the first day's object for that root.
/// The roster of `day` is those entries, with the day and the weight basis
/// of the certificate of `day` that names the root (neither is in the root;
/// a certificate is checked against the entries and their keys). `None` when
/// the object does not decode or hashes to another root.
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

/// An agreement found, and what the node shows its operator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Agreement {
    /// `protocol::reports::agreed_history`'s result.
    pub agreed: AgreedHistory,
    /// The words for the status (`data.history_note`) and the UI.
    pub note: String,
}

/// The words a node shows its operator for an agreement: the cycle, the
/// `historyRoot` and its leaf count, the root to reproduce, how many peers
/// agreed; and what to do with it.
pub fn agreement_note(agreed: &AgreedHistory) -> String {
    format!(
        "History agreed for cycle {}: historyRoot {} over {} leaves (cycle root {}). {} of {} peers asked agreed. \
         Compare the historyRoot with a source you trust; this node signs only after it reproduces the cycle root \
         from the history.",
        agreed.cycle_day,
        node_api::hex::h32(&agreed.history.root),
        agreed.history.count,
        node_api::hex::h32(&agreed.cycle_root),
        agreed.peers_agreed,
        agreed.peers_asked,
    )
}

fn peer_set(bootstrap: &[BootstrapPeer]) -> BTreeSet<String> {
    bootstrap.iter().map(|b| b.peer.to_base58()).collect()
}

/// One object query to `peer`: "not held" is no objects.
fn objects_from(
    net: &dyn Network,
    timeout: Duration,
    peer: &PeerRef,
    q: ObjectQuery,
) -> Result<Vec<Vec<u8>>, PortError> {
    match net.request(peer, &SyncRequest::Objects(q), timeout)? {
        SyncAnswer::Objects(o) => Ok(o),
        SyncAnswer::Refused(RefusedReason::NotHeld) => Ok(vec![]),
        SyncAnswer::Refused(r) => Err(PortError::Unavailable(format!("peer {} refused: {r:?}", peer.0))),
        _ => Err(PortError::Invalid(format!("peer {} answered another kind", peer.0))),
    }
}

/// [`HistoryClient::served_by`] over `net`, each request waiting at most
/// `timeout`; with `reports` false, only the certificates and their
/// rosters (B101: the signers of the days before the agreed one need no
/// CycleReports, and over Tor each request is a round trip of seconds).
fn served_from(
    net: &dyn Network,
    timeout: Duration,
    peer: &PeerRef,
    day: u32,
    reports: bool,
) -> Result<Served, PortError> {
    let certificates: Vec<Certificate> = objects_from(net, timeout, peer, ObjectQuery::Certificates(day))?
        .iter()
        .filter_map(|b| Certificate::decode(b).ok())
        .filter(|c| c.cycle_day == day)
        .collect();
    if !certificates.iter().any(|c| c.has(protocol::messages::flags::FINAL)) {
        return Ok(Served { rosters: vec![], certificates, reports: vec![] });
    }
    let roots: BTreeSet<B32> = certificates.iter().map(|c| c.roster_root).collect();
    let mut rosters = Vec::new();
    for root in roots.into_iter().take(ROSTERS_PER_PEER) {
        for b in objects_from(net, timeout, peer, ObjectQuery::Roster(root))? {
            // The same entries built on two days have one root, and a peer
            // serves the first day's object for it: the roster of `day` is
            // those entries (`roster_for_day`).
            if let Some(r) = roster_for_day(&b, root, day, &certificates) {
                rosters.push(r);
            }
        }
    }
    let reports: Vec<CycleReport> = if reports {
        objects_from(net, timeout, peer, ObjectQuery::CycleReports(day))?
            .iter()
            .filter_map(|b| CycleReport::decode(b).ok())
            .filter(|r| r.cycle_day == day)
            .collect()
    } else {
        Vec::new()
    };
    Ok(Served { rosters, certificates, reports })
}

/// D130's peer queries over a [`Network`].
pub struct HistoryClient {
    net: Arc<dyn Network>,
    /// The bootstrap list's peers (base58), asked first. A peer a holder
    /// adds while the node runs is asked first from then on
    /// ([`Self::set_bootstrap`]).
    bootstrap: Mutex<BTreeSet<String>>,
    timeout: Duration,
    /// [`FIRST_WAIT`], or what [`Self::with_first_wait`] set.
    first_wait: Duration,
    busy_wait: Duration,
    /// The peers that answered the last [`HistoryPeers::served`], asked
    /// first for grants and the bundle.
    answered: Mutex<Vec<PeerRef>>,
    /// Per cycle asked (the last few), the peers whose answer held a
    /// certificate of it: the machines that served it (D156).
    served_by_day: Mutex<BTreeMap<u32, Vec<PeerRef>>>,
    /// The peers that served pages of the last bundle, in the order first
    /// served.
    bundle_from: Mutex<Vec<PeerRef>>,
    /// While a bundle downloads: leaves taken, of the history's count.
    progress: Mutex<Option<(u64, u64)>>,
    /// The running walk's stop ([`HistoryPeers::stop_when`]): a round or a
    /// download ends at its next wait once it says true.
    stop: Mutex<Option<HistoryStop>>,
}

impl HistoryClient {
    /// A client over `net` that asks `bootstrap`'s peers first.
    pub fn new(net: Arc<dyn Network>, bootstrap: &[BootstrapPeer]) -> Self {
        HistoryClient {
            net,
            bootstrap: Mutex::new(peer_set(bootstrap)),
            timeout: REQUEST_TIMEOUT,
            first_wait: FIRST_WAIT,
            busy_wait: BUSY_WAIT,
            answered: Mutex::default(),
            served_by_day: Mutex::default(),
            bundle_from: Mutex::default(),
            progress: Mutex::default(),
            stop: Mutex::default(),
        }
    }

    /// A client for the node of `params` (its bootstrap list; on a devnet
    /// every other genesis node).
    ///
    /// # Errors
    ///
    /// A malformed bootstrap list.
    pub fn for_node(net: Arc<dyn Network>, params: &NetParams) -> Result<Self, PortError> {
        Ok(Self::new(net, &crate::hosts::known_peers(params)?))
    }

    /// Sets how long one request may take.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets how long a round waits for its first answers before it asks
    /// more peers, and for the others once it has enough ([`FIRST_WAIT`]).
    pub fn with_first_wait(mut self, wait: Duration) -> Self {
        self.first_wait = wait;
        self
    }

    /// Sets the wait after a round of busy answers.
    pub fn with_busy_wait(mut self, wait: Duration) -> Self {
        self.busy_wait = wait;
        self
    }

    /// The bootstrap list from now on: a peer added or removed while the
    /// node runs (Settings › Peers, `validator peers add`) is asked first,
    /// or no longer, from the next round, with no restart (round 3: a holder
    /// who added a friend's validator waited for a restart they did not know
    /// how to do).
    pub fn set_bootstrap(&self, bootstrap: &[BootstrapPeer]) {
        *self.bootstrap.lock().unwrap_or_else(|e| e.into_inner()) = peer_set(bootstrap);
    }

    /// The peers that answered the last round of [`HistoryPeers::served`],
    /// in the order asked: the machines the history came from.
    pub fn answered(&self) -> Vec<PeerRef> {
        self.answered.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The peers to ask: the connected bootstrap nodes, then the other
    /// peers, each in the order connected; at most `max`.
    pub fn choose(&self, connected: &[PeerRef], max: usize) -> Vec<PeerRef> {
        let boot = self.bootstrap.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let (first, others): (Vec<&PeerRef>, Vec<&PeerRef>) = connected.iter().partition(|p| boot.contains(&p.0));
        first.into_iter().chain(others).take(max).cloned().collect()
    }

    fn ask(&self, peer: &PeerRef, req: &SyncRequest) -> Result<SyncAnswer, PortError> {
        self.net.request(peer, req, self.timeout)
    }

    /// What `peer` serves for `day`: its certificates of the cycle, the
    /// Roster objects they name, its CycleReports. Objects that do not
    /// decode, or are of another cycle, are dropped. A peer that serves no
    /// FINAL certificate of the day is asked for nothing more: only a FINAL
    /// certificate counts for the history and the lease
    /// (`protocol::reports::agreed_history`, `majority_signers`), and over
    /// Tor each request is a round trip of seconds (round 3: release
    /// night's walk asked for the reports of eight empty days and of the
    /// day being signed, every ten minutes).
    ///
    /// # Errors
    ///
    /// The peer did not answer, or refused (other than "not held").
    pub fn served_by(&self, peer: &PeerRef, day: u32) -> Result<Served, PortError> {
        served_from(&*self.net, self.timeout, peer, day, true)
    }

    /// Grants by hash (`grantHash` under `registry_domain`), from the peers
    /// that answered last, then the others connected, until each is found;
    /// undecodable ones and ones not asked for are dropped. Their checks
    /// are the caller's (`protocol::grants::validate_grant`).
    pub fn grants(&self, hashes: &[B32], registry_domain: &B32) -> Vec<Grant> {
        let mut wanted: BTreeSet<B32> = hashes.iter().copied().collect();
        let mut out: BTreeMap<B32, Grant> = BTreeMap::new();
        for peer in self.preferred_peers() {
            if wanted.is_empty() {
                break;
            }
            let list: Vec<B32> = wanted.iter().copied().collect();
            for chunk in list.chunks(GRANTS_MAX) {
                let req = SyncRequest::Grants(GrantQuery::ByHash(chunk.to_vec()));
                let Ok(SyncAnswer::Grants(gs)) = self.ask(&peer, &req) else { break };
                for g in gs.iter().filter_map(|b| Grant::decode(b).ok()) {
                    let h = g.grant_hash(registry_domain);
                    if wanted.remove(&h) {
                        out.insert(h, g);
                    }
                }
            }
        }
        out.into_values().collect()
    }

    /// The statements `peer` makes that its keys run on it (D156); `None`
    /// when it refuses the question (a release before it) or does not
    /// answer.
    pub fn peer_keys(&self, peer: &PeerRef) -> Option<Vec<Vec<u8>>> {
        match self.ask(peer, &SyncRequest::Objects(ObjectQuery::PeerKeys)) {
            Ok(SyncAnswer::Objects(o)) => Some(o.into_iter().take(protocol::peerkeys::PEER_KEYS_MAX).collect()),
            Ok(_) | Err(_) => None,
        }
    }

    fn preferred_peers(&self) -> Vec<PeerRef> {
        let first = self.answered.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let mut out = first.clone();
        out.extend(self.net.peers().into_iter().filter(|p| !first.contains(p)));
        out
    }

    /// D130's agreement for the newest of `days` that has one (try newest
    /// first): what peers serve, the grants their rosters name (kept when
    /// [`protocol::grants::validate_grant`] passes with `canonical`, the
    /// node's check of a grant's refBlock), then
    /// [`protocol::reports::agreed_history`].
    ///
    /// # Errors
    ///
    /// Too few peers answered; or no day of `days` has an agreement. The
    /// error is the most useful one, not the last day's: the newest day's
    /// reason when a day was asked and had no agreement; else the shortfall
    /// of peers, which ends the walk at once, since the same peers answer
    /// for every older day. Round 1 kept the last day's, the oldest, often a
    /// day before the network's first certificate.
    pub fn find_agreement(
        &self,
        days: &[u32],
        registry_domain: &B32,
        network_id: &B32,
        exclusions: &ExclusionBook,
        canonical: &dyn Fn(u64, &B32) -> bool,
    ) -> Result<Agreement, PortError> {
        let mut why: Option<PortError> = None;
        for &day in days {
            let served = match self.served(day, HISTORY_PEERS_MIN) {
                Ok(s) => s,
                Err(e) => return Err(why.unwrap_or(e)),
            };
            let hashes: BTreeSet<B32> =
                served.iter().flat_map(|s| &s.rosters).flat_map(|r| r.entries.iter().map(|e| e.grant_hash)).collect();
            let hashes: Vec<B32> = hashes.into_iter().collect();
            let mut book = GrantBook::new();
            for g in self.grants(&hashes, registry_domain) {
                let ok = canonical(g.ref_block_number, &g.ref_block_hash);
                if let Ok(v) = protocol::grants::validate_grant(&g, registry_domain, ok) {
                    book.insert(v);
                }
            }
            if let Some(agreed) = agreed_history(day, &served, &book, exclusions, network_id) {
                let note = agreement_note(&agreed);
                return Ok(Agreement { agreed, note });
            }
            why.get_or_insert_with(|| {
                PortError::Unavailable(format!(
                    "cycle {day}: no STRONG certificate with a history reported by more than two thirds of the \
                     weight that a strict majority of {} peers serve",
                    served.len()
                ))
            });
        }
        Err(why.unwrap_or_else(|| PortError::Unavailable("no cycle to agree on".into())))
    }
}

/// One round of [`HistoryClient::served`] under way: the peers asked, in
/// the order asked, and what each answered (`None` while its request runs).
struct Round<'a> {
    client: &'a HistoryClient,
    day: u32,
    reports: bool,
    tx: std::sync::mpsc::Sender<(usize, Result<Served, PortError>)>,
    asked: Vec<PeerRef>,
    results: Vec<Option<Result<Served, PortError>>>,
}

impl Round<'_> {
    /// Asks `peer` on a thread of its own, which ends by itself when its
    /// requests do (each within the client's timeout): the round does not
    /// wait for a silent peer once it has what it needs.
    fn ask(&mut self, peer: PeerRef) {
        let i = self.asked.len();
        self.asked.push(peer.clone());
        self.results.push(None);
        let (net, timeout, day, reports, tx) =
            (self.client.net.clone(), self.client.timeout, self.day, self.reports, self.tx.clone());
        let spawned = std::thread::Builder::new().name("history-ask".into()).spawn(move || {
            let _ = tx.send((i, served_from(&*net, timeout, &peer, day, reports)));
        });
        if spawned.is_err() {
            self.results[i] = Some(Err(PortError::Io("a history request could not start".into())));
        }
    }

    /// Asks up to `n` connected peers not asked yet, in the order
    /// [`HistoryClient::choose`] gives, the connected peers read anew (B101:
    /// peers that connected since the round began are asked too); at most
    /// [`ASK_ROUND_MAX`] in the round. Returns how many it asked.
    fn ask_fresh(&mut self, n: usize) -> usize {
        let room = ASK_ROUND_MAX.saturating_sub(self.asked.len()).min(n);
        let fresh: Vec<PeerRef> = self
            .client
            .choose(&self.client.net.peers(), usize::MAX)
            .into_iter()
            .filter(|p| !self.asked.contains(p))
            .take(room)
            .collect();
        let k = fresh.len();
        for p in fresh {
            self.ask(p);
        }
        k
    }

    fn answered(&self) -> usize {
        self.results.iter().filter(|r| matches!(r, Some(Ok(_)))).count()
    }

    fn running(&self) -> usize {
        self.results.iter().filter(|r| r.is_none()).count()
    }

    /// Takes one answer; a peer that failed is replaced by one not asked
    /// yet, as before B101 (the rc.3 devnet: a joiner asked the same silent
    /// peer, round after round, while it waited for a second answer).
    fn take(&mut self, (i, r): (usize, Result<Served, PortError>)) {
        if let Err(e) = &r {
            tracing::debug!(peer = %self.asked[i].0, "history: no answer: {e}");
        }
        let failed = r.is_err();
        if let Some(slot) = self.results.get_mut(i) {
            *slot = Some(r);
        }
        if failed {
            self.ask_fresh(1);
        }
    }
}

impl HistoryClient {
    /// One round of [`HistoryPeers::served`] (`reports`) or
    /// [`HistoryPeers::signers`]: the first [`ASK_MAX`] connected peers at
    /// once, each on its own thread, and a peer not asked yet in place of
    /// each that fails. B101: when fewer than `peers` have answered after
    /// [`Self::with_first_wait`], the round also asks the connected peers it
    /// has not asked yet, those that connected since it began among them,
    /// and keeps the slow requests running; once it has `peers` answers it
    /// waits that long again for the others, then ends. A peer asked that
    /// has not answered by then counts as asked and serving nothing, as one
    /// whose request failed (P53 §11.4; conformance I15): ending a round
    /// early can only take answers away, never add one.
    fn round(&self, day: u32, peers: usize, reports: bool) -> Result<Vec<Served>, HistoryShort> {
        use std::sync::mpsc::RecvTimeoutError;
        // At least one: with a checkpoint (D156) one peer is enough, and the
        // node asks for two without one.
        let need = peers.max(1);
        let (tx, rx) = std::sync::mpsc::channel();
        let mut round = Round { client: self, day, reports, tx, asked: Vec::new(), results: Vec::new() };
        round.ask_fresh(ASK_MAX.max(need));
        let mut hedge_at = Instant::now() + self.first_wait;
        let mut enough_at: Option<Instant> = None;
        loop {
            // A walk given up ends its round at the next wait (the caller
            // says so; the requests still out end by their timeout).
            if self.stopped() {
                break;
            }
            let (answered, running) = (round.answered(), round.running());
            if running == 0 {
                // Every peer asked has finished. Too few answers: peers not
                // asked yet, if any connected since.
                if answered >= need || round.ask_fresh(need - answered) == 0 {
                    break;
                }
                continue;
            }
            let now = Instant::now();
            let until = if answered >= need {
                *enough_at.get_or_insert(now + self.first_wait)
            } else {
                if now >= hedge_at {
                    round.ask_fresh(ASK_MAX.max(need).saturating_sub(answered));
                    hedge_at = now + self.first_wait;
                }
                hedge_at
            };
            match rx.recv_timeout(until.saturating_duration_since(now)) {
                Ok(m) => round.take(m),
                Err(RecvTimeoutError::Timeout) if answered >= need => break,
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
        }
        let mut answered = Vec::new();
        let mut serving = Vec::new();
        let mut silent = 0usize;
        let mut served = Vec::new();
        for (p, r) in round.asked.iter().zip(std::mem::take(&mut round.results)) {
            match r {
                Some(Ok(s)) => {
                    answered.push(p.clone());
                    if !s.certificates.is_empty() {
                        serving.push(p.clone());
                    }
                    served.push(s);
                }
                // A peer asked that does not answer serves nothing: it
                // counts against the strict majority (P53 §11.4;
                // conformance I15).
                Some(Err(_)) | None => {
                    silent += 1;
                    served.push(Served::default());
                }
            }
        }
        let n = answered.len();
        *self.answered.lock().unwrap_or_else(|e| e.into_inner()) = answered;
        {
            let mut by_day = self.served_by_day.lock().unwrap_or_else(|e| e.into_inner());
            by_day.insert(day, serving);
            while by_day.len() > SERVED_DAYS_KEPT {
                by_day.pop_first();
            }
        }
        if n < need {
            // A peer asked that did not answer (a restart, an onion circuit
            // still being built): the node asks again within a minute. The
            // words are `HistoryShort`'s.
            let count = |x: usize| u32::try_from(x).unwrap_or(u32::MAX);
            return Err(HistoryShort {
                need: count(need),
                answered: count(n),
                asked: count(round.asked.len()),
                silent: count(silent),
            });
        }
        Ok(served)
    }
}

impl HistoryClient {
    fn set_progress(&self, p: Option<(u64, u64)>) {
        *self.progress.lock().unwrap_or_else(|e| e.into_inner()) = p;
    }

    /// Whether the running walk was given up ([`HistoryPeers::stop_when`]).
    fn stopped(&self) -> bool {
        let stop = self.stop.lock().unwrap_or_else(|e| e.into_inner()).clone();
        stop.is_some_and(|s| s())
    }

    /// A round's answer, or the walk's stop when it was given up meanwhile.
    fn round_or_stop(&self, day: u32, peers: usize, reports: bool) -> Result<Vec<Served>, HistoryError> {
        let r = self.round(day, peers, reports);
        if self.stopped() {
            return Err(HistoryError::Port(given_up()));
        }
        r.map_err(HistoryError::Short)
    }
}

/// A round or download a given-up walk ended.
fn given_up() -> PortError {
    PortError::Unavailable(GIVEN_UP.into())
}

/// The words of [`given_up`].
pub const GIVEN_UP: &str = "the walk was given up, so this ended at its next wait";

impl HistoryPeers for HistoryClient {
    fn served(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        self.round_or_stop(day, peers, true).map_err(PortError::from)
    }

    fn served_or_short(&self, day: u32, peers: usize) -> Result<Vec<Served>, HistoryError> {
        self.round_or_stop(day, peers, true)
    }

    fn signers(&self, day: u32, peers: usize) -> Result<Vec<Served>, PortError> {
        self.round_or_stop(day, peers, false).map_err(PortError::from)
    }

    fn stop_when(&self, stop: Option<HistoryStop>) {
        *self.stop.lock().unwrap_or_else(|e| e.into_inner()) = stop;
    }

    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError> {
        self.checked_bundle(history, &|_| Ok(()))
    }

    fn checked_bundle(
        &self,
        history: &History,
        check: &dyn Fn(&[u8]) -> Result<(), PortError>,
    ) -> Result<Vec<u8>, PortError> {
        self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if history.count == 0 {
            return Err(PortError::Invalid("an empty history has no bundle".into()));
        }
        node_api::sync::check_history_count(history.count)?;
        let peers = self.preferred_peers();
        if peers.is_empty() {
            return Err(PortError::Unavailable("no peer to take the history from".into()));
        }
        let result = self.download_checked(history, peers, check);
        self.set_progress(None);
        result
    }

    fn bundle_progress(&self) -> Option<(u64, u64)> {
        *self.progress.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The peers that served a certificate of `day` in its last round, then
    /// those that served pages of the last bundle, each once; each asked
    /// at once for its account statements, its location from its open
    /// connections.
    fn sources(&self, day: u32) -> Vec<HistorySource> {
        let mut peers: Vec<PeerRef> =
            self.served_by_day.lock().unwrap_or_else(|e| e.into_inner()).get(&day).cloned().unwrap_or_default();
        for p in self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            if !peers.contains(p) {
                peers.push(p.clone());
            }
        }
        // B101: statements are for transparency only, so a peer that has
        // gone silent holds the end of the walk up for the first wait at
        // most; its account is not known then.
        let (tx, rx) = std::sync::mpsc::channel();
        for (i, p) in peers.iter().enumerate() {
            let (net, p, timeout, tx) = (self.net.clone(), p.clone(), self.timeout, tx.clone());
            let _ = std::thread::Builder::new().name("history-keys".into()).spawn(move || {
                let statements = match net.request(&p, &SyncRequest::Objects(ObjectQuery::PeerKeys), timeout) {
                    Ok(SyncAnswer::Objects(o)) => Some(o.into_iter().take(protocol::peerkeys::PEER_KEYS_MAX).collect()),
                    Ok(_) | Err(_) => None,
                };
                let _ = tx.send((i, statements));
            });
        }
        drop(tx);
        let mut statements: Vec<Option<Vec<Vec<u8>>>> = vec![None; peers.len()];
        let end = Instant::now() + self.first_wait;
        for _ in 0..peers.len() {
            match rx.recv_timeout(end.saturating_duration_since(Instant::now())) {
                Ok((i, s)) => statements[i] = s,
                Err(_) => break,
            }
        }
        peers
            .into_iter()
            .zip(statements)
            .map(|(p, statements)| HistorySource {
                location: crate::location::location_of_peer(&self.net.peer_addresses(&p)),
                peer: p,
                statements,
            })
            .collect()
    }
}

/// Page provenance belongs to one candidate. Each run covers the leaves
/// from the preceding end (zero for the first run) to its exclusive end.
/// Keep each peer ID just once, in first-contribution order.
#[derive(Default)]
struct PageSources {
    peers: Vec<PeerRef>,
    runs: Vec<(u64, usize)>,
}

impl PageSources {
    fn record(&mut self, peer: &PeerRef, end: u64) {
        if let Some((last, _)) = self.runs.last_mut().filter(|(_, i)| &self.peers[*i] == peer) {
            *last = end;
            return;
        }
        let index = self.peers.iter().position(|p| p == peer).unwrap_or_else(|| {
            self.peers.push(peer.clone());
            self.peers.len() - 1
        });
        self.runs.push((end, index));
    }

    fn sole_source(&self, count: u64) -> Option<&PeerRef> {
        match self.runs.as_slice() {
            [(end, source)] if *end == count => self.peers.get(*source),
            _ => None,
        }
    }
}

impl HistoryClient {
    fn download_checked(
        &self,
        history: &History,
        mut peers: Vec<PeerRef>,
        check: &dyn Fn(&[u8]) -> Result<(), PortError>,
    ) -> Result<Vec<u8>, PortError> {
        let mut sources = PageSources::default();
        let mut dropped = BTreeSet::new();
        let bytes = self.download(&mut peers, history, &mut sources, &mut dropped, false)?;
        let mut last = match check(&bytes) {
            Ok(()) => {
                *self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()) = sources.peers;
                return Ok(bytes);
            }
            Err(e @ PortError::Invalid(_)) => e,
            Err(e) => return Err(e),
        };
        drop(bytes);
        // Only a sole contributor can be ruled out from a complete
        // refusal. A mixed download has no per-page inclusion proofs.
        // Try independent sources first, then each contributor in
        // isolation. All exclusions end with this download.
        if let Some(sole) = sources.sole_source(history.count) {
            dropped.insert(sole.clone());
        }
        let contributors = sources.peers;
        drop(sources.runs);
        for _ in 0..ASK_MAX {
            if self.stopped() {
                return Err(given_up());
            }
            let next = self
                .preferred_peers()
                .into_iter()
                .filter(|p| !dropped.contains(p))
                .min_by_key(|p| contributors.contains(p));
            let Some(peer) = next else { break };
            dropped.insert(peer.clone());
            let mut isolated = PageSources::default();
            let mut only = vec![peer];
            let bytes = match self.download(&mut only, history, &mut isolated, &mut dropped, true) {
                Ok(bytes) => bytes,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            match check(&bytes) {
                Ok(()) => {
                    *self.bundle_from.lock().unwrap_or_else(|e| e.into_inner()) = isolated.peers;
                    return Ok(bytes);
                }
                Err(e @ PortError::Invalid(_)) => last = e,
                Err(e) => return Err(e),
            }
        }
        Err(last)
    }

    /// One candidate, from leaf zero. An isolated retry never adds
    /// another peer, even after a transient failure.
    fn download(
        &self,
        peers: &mut Vec<PeerRef>,
        history: &History,
        sources: &mut PageSources,
        dropped: &mut BTreeSet<PeerRef>,
        isolated: bool,
    ) -> Result<Vec<u8>, PortError> {
        let mut asm = crate::wire::BundleAssembler::new(*history);
        self.set_progress(Some((0, history.count)));
        let started = Instant::now();
        // The tenth of the history last logged.
        let mut logged = 0u64;
        // Each peer: when it may be asked again, and its transport failures
        // in a row. A serving host answers one peer at most
        // `MAX_ANSWER_BYTES_PER_SEC_PER_PEER` (twice that in a burst) and
        // drops what is over, so pages are asked of each peer at half that
        // rate, and a dropped answer is a reason to wait, not to give the
        // peer up (the stage-B devnet: a joiner on loopback asked faster than
        // that, every server dropped a page within seconds, and the join
        // never finished). An invalid page drops the peer at once.
        let mut next_ok: Vec<Instant> = vec![Instant::now(); peers.len()];
        let mut failures: Vec<usize> = vec![0; peers.len()];
        // The leaves asked of each peer, by how fast it answered.
        let mut leaves: Vec<u32> = vec![HISTORY_PAGE_LEAVES_MAX; peers.len()];
        let mut at = 0usize;
        // Busy answers in a row; BUSY_ROUNDS_MAX rounds of them give up.
        let mut busy = 0usize;
        // B101: the peers that connected since the download began are asked
        // too, once a page fails and when none is left (rc.7's home joiner:
        // its one peer went silent mid-download during a rollout, and it
        // waited 19 minutes while others had connected).
        let join_new = |peers: &mut Vec<PeerRef>,
                        next_ok: &mut Vec<Instant>,
                        failures: &mut Vec<usize>,
                        leaves: &mut Vec<u32>,
                        dropped: &BTreeSet<PeerRef>| {
            if isolated {
                return;
            }
            for p in self.choose(&self.net.peers(), usize::MAX) {
                if !peers.contains(&p) && !dropped.contains(&p) {
                    peers.push(p);
                    next_ok.push(Instant::now());
                    failures.push(0);
                    leaves.push(HISTORY_PAGE_LEAVES_MAX);
                }
            }
        };
        while !asm.is_complete() {
            // A walk given up ends its download before the next page.
            if self.stopped() {
                return Err(given_up());
            }
            if peers.is_empty() {
                join_new(peers, &mut next_ok, &mut failures, &mut leaves, dropped);
            }
            if peers.is_empty() {
                return Err(PortError::Unavailable(format!(
                    "every peer failed to serve the history at leaf {} of {}",
                    asm.next_leaf(),
                    history.count
                )));
            }
            // The next peer in turn, or the one free soonest.
            at %= peers.len();
            let now = Instant::now();
            if next_ok[at] > now {
                let soonest = (0..peers.len()).min_by_key(|&i| (next_ok[i], (i + peers.len() - at) % peers.len()));
                at = soonest.unwrap_or(at);
                if next_ok[at] > now {
                    std::thread::sleep(next_ok[at] - now);
                }
            }
            let peer = peers[at].clone();
            let req = SyncRequest::History {
                history_root: history.root,
                history_count: history.count,
                from_leaf: asm.next_leaf(),
                max_leaves: leaves[at],
            };
            let asked = Instant::now();
            // An invalid page or a refusal drops the peer (`true`); a
            // transport failure is retried a few times first.
            let page: Result<usize, (bool, PortError)> = match self.ask(&peer, &req) {
                Ok(SyncAnswer::History { from_leaf, entries, more }) => {
                    match asm.push_requested(from_leaf, &entries, more, leaves[at]) {
                        Ok(()) => Ok(entries.len()),
                        Err(e @ PortError::Unavailable(_)) => return Err(e),
                        Err(e) => Err((true, e)),
                    }
                }
                Ok(SyncAnswer::Refused(RefusedReason::Busy)) => {
                    // Busy is not a fault: the next peer, this one later.
                    busy += 1;
                    if busy >= peers.len() * BUSY_ROUNDS_MAX {
                        return Err(PortError::Unavailable("every peer is busy; the history waits".into()));
                    }
                    next_ok[at] = Instant::now() + self.busy_wait;
                    at += 1;
                    continue;
                }
                Ok(SyncAnswer::Refused(r)) => Err((true, PortError::Unavailable(format!("refused: {r:?}")))),
                Ok(_) => Err((true, PortError::Invalid("an answer of another kind".into()))),
                Err(e) => Err((false, e)),
            };
            match page {
                Ok(bytes) => {
                    busy = 0;
                    failures[at] = 0;
                    leaves[at] = next_page_leaves(leaves[at], Some(asked.elapsed()));
                    sources.record(&peer, asm.next_leaf());
                    next_ok[at] = asked + pace(bytes);
                    at += 1;
                    let done = asm.next_leaf().min(history.count);
                    self.set_progress(Some((done, history.count)));
                    let tenth = done.saturating_mul(10) / history.count.max(1);
                    if tenth > logged {
                        logged = tenth;
                        tracing::info!(
                            leaves = done,
                            of = history.count,
                            peers = peers.len(),
                            secs = started.elapsed().as_secs(),
                            "history: taking the agreed history from peers, {}%",
                            tenth * 10
                        );
                    }
                }
                Err((fatal, e)) => {
                    tracing::debug!(peer = %peer.0, "history page refused: {e}");
                    failures[at] += 1;
                    if fatal || failures[at] >= TRANSIENT_FAILURES_MAX {
                        dropped.insert(peers.remove(at));
                        next_ok.remove(at);
                        failures.remove(at);
                        leaves.remove(at);
                        join_new(peers, &mut next_ok, &mut failures, &mut leaves, dropped);
                    } else {
                        join_new(peers, &mut next_ok, &mut failures, &mut leaves, dropped);
                        next_ok[at] = Instant::now() + self.busy_wait * (1 << failures[at].min(4));
                        leaves[at] = next_page_leaves(leaves[at], None);
                        at += 1;
                    }
                }
            }
        }
        asm.finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::ports::HISTORY_NO_ANSWER_THIS_ROUND;

    struct NoNet(Vec<PeerRef>);

    impl Network for NoNet {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, _: &PeerRef, _: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            Err(PortError::Unavailable("no".into()))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.0.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    fn bp(op: &str) -> BootstrapPeer {
        let peer = p2p::Keypair::generate_ed25519().public().to_peer_id();
        let addr = format!("/ip4/192.0.2.1/tcp/4001/p2p/{peer}").parse().unwrap();
        BootstrapPeer { operator: op.into(), addr, peer }
    }

    #[test]
    fn bootstrap_nodes_come_first() {
        let (a1, a2, b1) = (bp("a"), bp("a"), bp("b"));
        let other = PeerRef(p2p::Keypair::generate_ed25519().public().to_peer_id().to_base58());
        let r = |b: &BootstrapPeer| PeerRef(b.peer.to_base58());
        let c = HistoryClient::new(Arc::new(NoNet(vec![])), &[a1.clone(), a2.clone(), b1.clone()]);
        let connected = vec![other.clone(), r(&a1), r(&a2), r(&b1)];
        assert_eq!(c.choose(&connected, 8), vec![r(&a1), r(&a2), r(&b1), other.clone()]);
        assert_eq!(c.choose(&connected, 2), vec![r(&a1), r(&a2)]);
    }

    /// Round 3: a peer added while the node runs is asked first at the next
    /// round, with no restart; a removed one no longer.
    #[test]
    fn a_peer_added_while_running_is_asked_first_without_a_restart() {
        let (a1, b1) = (bp(""), bp("a friend"));
        let r = |b: &BootstrapPeer| PeerRef(b.peer.to_base58());
        let connected = vec![r(&a1), r(&b1)];
        let c = HistoryClient::new(Arc::new(NoNet(vec![])), std::slice::from_ref(&a1));
        assert_eq!(c.choose(&connected, 1), vec![r(&a1)]);
        c.set_bootstrap(std::slice::from_ref(&b1));
        assert_eq!(c.choose(&connected, 1), vec![r(&b1)]);
        c.set_bootstrap(&[]);
        assert_eq!(c.choose(&connected, 2), connected);
    }

    #[test]
    fn an_impossible_history_count_is_rejected_before_selecting_a_peer() {
        let c = HistoryClient::new(Arc::new(NoNet(vec![])), &[]);
        let history = History { root: [1; 32], count: u64::MAX };
        assert!(matches!(c.bundle(&history), Err(PortError::Invalid(_))));
        assert_eq!(c.bundle_progress(), None);
    }

    #[test]
    fn no_answer_is_no_history() {
        let c = HistoryClient::new(Arc::new(NoNet(vec![PeerRef("x".into())])), &[]);
        assert!(matches!(c.served(20_745, 2), Err(PortError::Unavailable(_))));
        assert!(c.bundle(&History { root: [1; 32], count: 0 }).is_err());
        assert!(c.bundle(&History { root: [1; 32], count: 5 }).is_err());
        let agreed = AgreedHistory {
            cycle_day: 20_745,
            history: History { root: [0xab; 32], count: 123 },
            cycle_root: [0xcd; 32],
            roster_root: [0; 32],
            peers_agreed: 3,
            peers_asked: 4,
        };
        let note = agreement_note(&agreed);
        assert!(note.contains("cycle 20745") && note.contains("0xabab") && note.contains("3 of 4 peers"));
        assert!(!note.contains("operator"), "D156: no operators: {note}");
    }

    /// Peers that answer every object query with nothing, except `down`.
    struct Quiet(Vec<PeerRef>);

    impl Network for Quiet {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, _: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            if p.0 == "down" {
                return Err(PortError::Unavailable("timeout".into()));
            }
            Ok(SyncAnswer::Objects(vec![]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.0.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// Conformance I15: a peer asked that does not answer counts as serving
    /// nothing, so the strict majority is of the peers asked.
    #[test]
    fn a_peer_that_does_not_answer_counts_against() {
        let (a, b) = (bp("a"), bp("b"));
        let r = |x: &BootstrapPeer| PeerRef(x.peer.to_base58());
        let net = Arc::new(Quiet(vec![r(&a), r(&b), PeerRef("down".into())]));
        let c = HistoryClient::new(net, &[a.clone(), b.clone()]);
        let served = c.served(20_745, 2).unwrap();
        assert_eq!(served.len(), 3, "the silent peer is in the count");
        let net = Arc::new(Quiet(vec![r(&a), PeerRef("down".into()), PeerRef("down".into())]));
        let c = HistoryClient::new(net, &[a, b]);
        assert!(c.served(20_745, 2).is_err(), "one answer is too few");
    }

    /// Peers that answer every object query with nothing, except those in
    /// `down`, whose requests fail.
    struct SomeDown(Vec<PeerRef>, BTreeSet<String>);

    impl Network for SomeDown {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, _: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            if self.1.contains(&p.0) {
                return Err(PortError::Unavailable(
                    "request: IO error on outbound stream: unexpected end of file".into(),
                ));
            }
            Ok(SyncAnswer::Objects(vec![]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.0.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// The rc.3 devnet's joiner asked the same silent peer round after
    /// round. A peer that does not answer counts as asked and not answered,
    /// and a connected peer not asked yet is asked in its place, in the same
    /// round: here the first eight asked are silent, the two after them
    /// answer, and the round has its two answers.
    #[test]
    fn a_silent_peer_is_replaced_by_one_not_asked_yet() {
        let silent: Vec<BootstrapPeer> = (0..ASK_MAX).map(|i| bp(&format!("a{i}"))).collect();
        let (y, z) = (bp("y"), bp("z"));
        let r = |x: &BootstrapPeer| PeerRef(x.peer.to_base58());
        let all: Vec<BootstrapPeer> = silent.iter().cloned().chain([y.clone(), z.clone()]).collect();
        let down: BTreeSet<String> = silent.iter().map(|b| r(b).0).collect();
        let net = Arc::new(SomeDown(all.iter().map(r).collect(), down));
        let c = HistoryClient::new(net.clone(), &all);
        assert_eq!(c.choose(&net.peers(), ASK_MAX)[..ASK_MAX], silent.iter().map(r).collect::<Vec<_>>()[..]);
        let served = c.served(20_745, 2).unwrap();
        assert_eq!(served.len(), ASK_MAX + 2, "the silent peers count as asked");
        let answered = c.answered.lock().unwrap().clone();
        assert_eq!(answered, vec![r(&y), r(&z)]);
        // With no peer left to ask, the round says how many answered.
        let only: Vec<BootstrapPeer> = silent.iter().cloned().chain([y.clone()]).collect();
        let net = Arc::new(SomeDown(only.iter().map(r).collect(), silent.iter().map(|b| r(b).0).collect()));
        let c = HistoryClient::new(net, &only);
        let Err(PortError::Unavailable(e)) = c.served(20_745, 2) else { panic!("one answer is too few") };
        assert!(e.contains("1 of the 9 asked answered"), "{e}");
    }

    /// D156: who serves is not counted. One answer is enough when the node
    /// asks for one (it holds a checkpoint), from any peer, bootstrap node
    /// or not; two are needed when it asks for two (a devnet with no
    /// checkpoint), and the words say how many answered.
    #[test]
    fn one_answer_is_enough_when_one_is_asked_for() {
        let a = bp("");
        let r = |x: &BootstrapPeer| PeerRef(x.peer.to_base58());
        let stranger = PeerRef(p2p::Keypair::generate_ed25519().public().to_peer_id().to_base58());
        let c = HistoryClient::new(Arc::new(Quiet(vec![stranger.clone()])), std::slice::from_ref(&a));
        assert_eq!(c.served(20_745, 1).unwrap().len(), 1, "a peer not on the bootstrap list serves it alone");
        assert_eq!(c.answered(), vec![stranger]);
        let Err(PortError::Unavailable(e)) = c.served(20_745, 2) else { panic!("one answer of two") };
        assert_eq!(e, "waiting for two peers to serve the history: 1 of the 1 asked answered");
        // Nobody answered: the words the page maps, and the quick retry.
        let c = HistoryClient::new(Arc::new(Quiet(vec![PeerRef("down".into()), r(&a)])), &[]);
        assert!(c.served(20_745, 1).is_ok());
        let c = HistoryClient::new(Arc::new(Quiet(vec![PeerRef("down".into()), PeerRef("down".into())])), &[]);
        let Err(PortError::Unavailable(e)) = c.served(20_745, 1) else { panic!("nobody answered") };
        assert_eq!(
            e,
            format!(
                "waiting for a peer to serve the history: 0 of the 2 asked answered; 2 {HISTORY_NO_ANSWER_THIS_ROUND}"
            )
        );
    }

    /// Peers that answer every request but the ones about `day` from the
    /// peers in `quiet`: a bootstrap node that restarts during a round.
    struct QuietOn {
        peers: Vec<PeerRef>,
        quiet: Vec<PeerRef>,
        day: u32,
    }

    impl Network for QuietOn {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            let day = match r {
                SyncRequest::Objects(ObjectQuery::Certificates(d) | ObjectQuery::CycleReports(d)) => Some(*d),
                _ => None,
            };
            if self.quiet.contains(p) && day == Some(self.day) {
                return Err(PortError::Unavailable("timeout".into()));
            }
            Ok(SyncAnswer::Objects(vec![]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.peers.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// rc.2: a bootstrap node that restarted during a round. The note says a
    /// peer asked did not answer this round, so the node asks again within a
    /// minute; the day before, it answers.
    #[test]
    fn a_peer_that_did_not_answer_this_round_is_said() {
        let (a1, b1) = (bp(""), bp(""));
        let r = |x: &BootstrapPeer| PeerRef(x.peer.to_base58());
        let net = QuietOn { peers: vec![r(&a1), r(&b1)], quiet: vec![r(&b1)], day: 20_745 };
        let c = HistoryClient::new(Arc::new(net), &[a1, b1]);
        let Err(PortError::Unavailable(e)) = c.served(20_745, 2) else { panic!("b1 did not answer") };
        assert_eq!(e, format!("waiting for two peers to serve the history: 1 of the 2 asked answered; 1 {HISTORY_NO_ANSWER_THIS_ROUND}"));
        assert!(c.served(20_745, 1).is_ok(), "one is enough with a checkpoint");
        assert!(c.served(20_744, 2).is_ok());
    }

    /// The walk's error is the most useful one, not the last day's: a day
    /// with no agreement gives the reason, and a shortfall on an older day
    /// (a restart during the walk) does not replace it; a shortfall on the
    /// newest day ends the walk with the client's words.
    #[test]
    fn find_agreement_keeps_the_most_useful_reason() {
        let (a1, a2, b1) = (bp(""), bp(""), bp("alice"));
        let r = |x: &BootstrapPeer| PeerRef(x.peer.to_base58());
        let (rd, nid) = ([1u8; 32], [2u8; 32]);
        let find = |quiet_day: u32, days: &[u32]| {
            let net = QuietOn { peers: vec![r(&a1), r(&a2), r(&b1)], quiet: vec![r(&b1)], day: quiet_day };
            let c = HistoryClient::new(Arc::new(net), &[a1.clone(), a2.clone(), b1.clone()]);
            match c.find_agreement(days, &rd, &nid, &ExclusionBook::new(), &|_, _| true) {
                Err(PortError::Unavailable(e)) => e,
                other => panic!("no agreement expected: {other:?}"),
            }
        };
        // Newest day answered, nothing certified; alice's node goes quiet on
        // the older day: the newest day's reason stays.
        let e = find(20_744, &[20_745, 20_744, 20_743]);
        assert!(e.starts_with("cycle 20745: no STRONG certificate"), "{e}");
        // Every day answered: still the newest day's, not the last one's.
        let e = find(1, &[20_745, 20_744, 20_743]);
        assert!(e.starts_with("cycle 20745: "), "{e}");
        // Quiet on the newest day, with too few answers for that day: the
        // walk ends there, in the client's words.
        let net = QuietOn { peers: vec![r(&a1), r(&b1)], quiet: vec![r(&b1)], day: 20_745 };
        let c = HistoryClient::new(Arc::new(net), &[a1.clone(), b1.clone()]);
        let Err(PortError::Unavailable(e)) =
            c.find_agreement(&[20_745, 20_744], &rd, &nid, &ExclusionBook::new(), &|_, _| true)
        else {
            panic!("no agreement")
        };
        assert!(e.starts_with("waiting for two peers") && e.contains(HISTORY_NO_ANSWER_THIS_ROUND), "{e}");
    }

    /// Peers answering history pages by script: busy, broken, or from a
    /// bundle.
    struct Pages {
        peers: Vec<PeerRef>,
        pages: crate::wire::BundlePages,
        asked: Mutex<Vec<String>>,
    }

    impl Network for Pages {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            self.asked.lock().unwrap().push(p.0.clone());
            match p.0.as_str() {
                "busy" => Ok(SyncAnswer::Refused(RefusedReason::Busy)),
                "previous" => {
                    let history = self.pages.history();
                    let previous = Arc::new(bundle_version(history.count, 1));
                    Ok(crate::wire::BundlePages::new(previous, history)?.page(r))
                }
                "broken" => {
                    let SyncRequest::History { from_leaf, .. } = r else { unreachable!() };
                    Ok(SyncAnswer::History { from_leaf: *from_leaf, entries: vec![0, 0, 0, 9, 1], more: true })
                }
                "down" => Err(PortError::Unavailable("timeout".into())),
                _ => Ok(self.pages.page(r)),
            }
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.peers.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    fn bundle_of(leaves: u64) -> Vec<u8> {
        bundle_version(leaves, 0)
    }

    fn bundle_version(leaves: u64, revision: u8) -> Vec<u8> {
        let mut b = b"6529HB\x00\x01".to_vec();
        b.extend_from_slice(&[0; 88]);
        b.extend_from_slice(&leaves.to_be_bytes());
        for i in 0..leaves {
            b.extend_from_slice(&3u32.to_be_bytes());
            b.extend_from_slice(&[(i as u8).wrapping_add(revision); 3]);
        }
        let h = keys::keccak256(&b);
        b.extend_from_slice(&h);
        b
    }

    #[test]
    fn page_runs_cover_the_exact_leaves_from_each_peer() {
        let mut sources = PageSources::default();
        let (a, b) = (PeerRef("a".into()), PeerRef("b".into()));
        sources.record(&a, 2);
        sources.record(&a, 5);
        assert_eq!(sources.sole_source(5), Some(&a));
        assert_eq!(sources.sole_source(6), None);
        sources.record(&b, 6);
        sources.record(&a, 7);
        assert_eq!(sources.runs, [(5, 0), (6, 1), (7, 0)]);
        assert_eq!(sources.sole_source(7), None);
        assert_eq!(sources.peers, [a, b]);
    }

    #[test]
    fn checked_download_retries_a_whole_bundle_from_one_source() {
        for (count, peers, expected, winner) in [
            (2, vec!["previous", "current"], vec!["previous", "current"], "current"),
            (8_193, vec!["previous", "current", "fresh"], vec!["previous", "current", "fresh", "fresh"], "fresh"),
            (
                8_193,
                vec!["previous", "current"],
                vec!["previous", "current", "previous", "previous", "current", "current"],
                "current",
            ),
        ] {
            let history = History { root: [7; 32], count };
            let bytes = bundle_of(count);
            let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
            let net = Arc::new(Pages { peers: named(&peers), pages, asked: Mutex::default() });
            let client = HistoryClient::new(net.clone(), &[]);
            let got = client.checked_bundle(&history, &|candidate| {
                if candidate == bytes {
                    Ok(())
                } else {
                    Err(PortError::Invalid("different history".into()))
                }
            });
            assert_eq!(got.unwrap(), bytes);
            assert_eq!(*net.asked.lock().unwrap(), expected);
            assert_eq!(*client.bundle_from.lock().unwrap(), named(&[winner]));
            assert_eq!(client.bundle_progress(), None);
        }
    }

    #[test]
    fn checked_download_limits_retries_and_credits_no_rejected_source() {
        let history = History { root: [7; 32], count: 2 };
        let pages = crate::wire::BundlePages::new(Arc::new(bundle_of(2)), history).unwrap();
        let peers = (0..ASK_MAX + 4).map(|i| PeerRef(format!("peer{i}"))).collect();
        let net = Arc::new(Pages { peers, pages, asked: Mutex::default() });
        let client = HistoryClient::new(net.clone(), &[]);
        let r = client.checked_bundle(&history, &|_| Err(PortError::Invalid("different history".into())));
        assert!(matches!(r, Err(PortError::Invalid(_))));
        let attempts = std::mem::take(&mut *net.asked.lock().unwrap());
        assert_eq!(attempts.len(), ASK_MAX + 1);
        assert_eq!(attempts.iter().collect::<BTreeSet<_>>().len(), attempts.len());
        assert!(client.bundle_from.lock().unwrap().is_empty());
        assert_eq!(client.bundle_progress(), None);
        let r = client.checked_bundle(&history, &|_| Err(PortError::Io("local issue".into())));
        assert!(matches!(r, Err(PortError::Io(_))));
        assert_eq!(net.asked.lock().unwrap().len(), 1);
        net.asked.lock().unwrap().clear();
        let r = client.checked_bundle(&history, &|_| {
            client.stop_when(Some(Arc::new(|| true)));
            Err(PortError::Invalid("different history".into()))
        });
        assert!(matches!(r, Err(PortError::Unavailable(e)) if e == GIVEN_UP));
        assert_eq!(net.asked.lock().unwrap().len(), 1);
        assert!(client.bundle_from.lock().unwrap().is_empty());
        assert_eq!(client.bundle_progress(), None);
    }

    /// The pages of `pages` from "first" until it has served `serve`
    /// pages, then nothing from it (each request held `hold`, then failed);
    /// "later" serves every page and is connected only once "first" went
    /// silent.
    struct Restarting {
        pages: crate::wire::BundlePages,
        serve: usize,
        hold: Duration,
        served: Mutex<usize>,
        asked: Mutex<Vec<String>>,
    }

    impl Network for Restarting {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            self.asked.lock().unwrap().push(p.0.clone());
            if p.0 == "first" {
                let mut n = self.served.lock().unwrap();
                if *n >= self.serve {
                    drop(n);
                    std::thread::sleep(self.hold);
                    return Err(PortError::Unavailable("timeout".into()));
                }
                *n += 1;
            }
            Ok(self.pages.page(r))
        }
        fn peers(&self) -> Vec<PeerRef> {
            let mut p = vec![PeerRef("first".into())];
            if *self.served.lock().unwrap() >= self.serve {
                p.push(PeerRef("later".into()));
            }
            p
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// B101, rc.7's home join through Tor during a rollout: the one peer
    /// connected served part of the history and went silent mid-download,
    /// and other peers had connected since; the joiner waited 19 minutes.
    /// The peers that connected since the download began are asked once a
    /// page fails, and the bundle comes whole from them.
    #[test]
    fn a_download_takes_the_rest_from_peers_that_connected_after_its_peer_went_silent() {
        let history = History { root: [7; 32], count: 20_000 };
        let bytes = bundle_of(20_000);
        let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
        let net = Arc::new(Restarting {
            pages,
            serve: 1,
            hold: Duration::from_millis(200),
            served: Mutex::default(),
            asked: Mutex::default(),
        });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(1));
        let t = Instant::now();
        assert_eq!(c.bundle(&history).unwrap(), bytes);
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        let asked = net.asked.lock().unwrap().clone();
        assert!(asked.iter().any(|p| p == "later"), "{asked:?}");
        assert!(asked.iter().filter(|p| *p == "first").count() <= 1 + TRANSIENT_FAILURES_MAX, "{asked:?}");
    }

    #[test]
    fn the_bundle_comes_from_the_peers_that_serve_it_busy_ones_later() {
        let history = History { root: [7; 32], count: 20_000 };
        let bytes = bundle_of(20_000);
        let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
        let peers = ["busy", "broken", "down", "good"].map(|p| PeerRef(p.into())).to_vec();
        let net = Arc::new(Pages { peers, pages: pages.clone(), asked: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(1));
        assert_eq!(c.bundle(&history).unwrap(), bytes);
        let asked = net.asked.lock().unwrap().clone();
        assert_eq!(asked.iter().filter(|p| *p == "broken").count(), 1, "an invalid page drops its peer at once");
        assert_eq!(
            asked.iter().filter(|p| *p == "down").count(),
            TRANSIENT_FAILURES_MAX,
            "a peer that fails in transport is tried a few times, then dropped"
        );
        assert!(asked.iter().filter(|p| *p == "good").count() >= 3, "three pages of 8,192 leaves");

        // Only busy peers: given up after the rounds allowed.
        let net = Arc::new(Pages { peers: vec![PeerRef("busy".into())], pages, asked: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(1));
        assert!(matches!(c.bundle(&history), Err(PortError::Unavailable(_))));
        assert_eq!(net.asked.lock().unwrap().len(), BUSY_ROUNDS_MAX);
    }

    /// Servers that drop an answer (end of file, as a p2p host does past its
    /// answer rate for one peer) when the same peer asks again too soon.
    struct RateLimited {
        peers: Vec<PeerRef>,
        pages: crate::wire::BundlePages,
        /// Per server: when it last answered, and how many bytes.
        last: Mutex<BTreeMap<String, (Instant, usize)>>,
        dropped: Mutex<usize>,
    }

    impl Network for RateLimited {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            let mut last = self.last.lock().unwrap();
            if let Some((at, bytes)) = last.get(&p.0) {
                // The host's own rate: twice what the client paces itself to.
                if at.elapsed() < pace(*bytes) / 2 {
                    *self.dropped.lock().unwrap() += 1;
                    return Err(PortError::Unavailable("IO error on outbound stream: unexpected end of file".into()));
                }
            }
            let a = self.pages.page(r);
            if let SyncAnswer::History { entries, .. } = &a {
                last.insert(p.0.clone(), (Instant::now(), entries.len()));
            }
            Ok(a)
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.peers.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// The stage-B devnet: a joiner on loopback asked its three servers for
    /// pages faster than a host answers one peer, every server dropped a
    /// page within seconds, the joiner gave each up at once and never
    /// finished. Paced at half that rate, every page comes, and none is
    /// dropped.
    #[test]
    fn a_joiner_paces_its_pages_to_what_each_server_answers() {
        let history = History { root: [7; 32], count: 120_000 };
        let bytes = bundle_of(120_000);
        let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
        let peers = ["a", "b", "c"].map(|p| PeerRef(p.into())).to_vec();
        let net = Arc::new(RateLimited { peers, pages, last: Mutex::default(), dropped: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(5));
        assert_eq!(c.bundle(&history).unwrap(), bytes);
        assert_eq!(*net.dropped.lock().unwrap(), 0, "no page asked of a server before it would answer");
        assert!(pace(4 * 1024 * 1024) >= Duration::from_secs(1), "a full answer waits about two seconds");
    }

    /// Each peer's pages follow how fast it answers: a page slower than
    /// PAGE_SLOW, or one that failed in transport, halves the next, down to
    /// PAGE_LEAVES_MIN; a fast one doubles it back, up to the protocol's
    /// most. The live Tor measurement of 2026-11-02 (8,192 leaves, about
    /// 2.6 MB, in 33 s on average against a 60 s request limit) asked for it.
    #[test]
    fn each_peers_pages_follow_how_fast_it_answers() {
        let max = HISTORY_PAGE_LEAVES_MAX;
        let s = Duration::from_secs;
        assert_eq!(next_page_leaves(max, Some(s(33))), max / 2, "the live Tor page halves");
        assert_eq!(next_page_leaves(max / 2, Some(s(17))), max / 2, "half the page, half the time: kept");
        assert_eq!(next_page_leaves(max / 2, Some(s(2))), max);
        assert_eq!(next_page_leaves(max, Some(s(1))), max, "never past the protocol's most");
        assert_eq!(next_page_leaves(max, None), max / 2, "a timeout halves too");
        assert_eq!(next_page_leaves(PAGE_LEAVES_MIN, None), PAGE_LEAVES_MIN);

        // Through the download: a peer that times out once is asked half
        // the leaves next, and the bundle is whole.
        struct Flaky {
            pages: crate::wire::BundlePages,
            asked: Mutex<Vec<u32>>,
        }
        impl Network for Flaky {
            fn start(
                &self,
                _: Arc<dyn node_api::InboundValidator>,
                _: Arc<dyn node_api::SyncServer>,
            ) -> Result<(), PortError> {
                Ok(())
            }
            fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
                Ok(())
            }
            fn request(&self, _: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
                let SyncRequest::History { max_leaves, .. } = r else { unreachable!() };
                let mut asked = self.asked.lock().unwrap();
                asked.push(*max_leaves);
                if asked.len() == 2 {
                    return Err(PortError::Unavailable("timed out".into()));
                }
                Ok(self.pages.page(r))
            }
            fn peers(&self) -> Vec<PeerRef> {
                vec![PeerRef("p".into())]
            }
            fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
                None
            }
            fn status(&self) -> node_api::ports::NetStatus {
                Default::default()
            }
            fn shutdown(&self) {}
        }
        let history = History { root: [7; 32], count: 30_000 };
        let bytes = bundle_of(30_000);
        let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
        let net = Arc::new(Flaky { pages, asked: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(1));
        assert_eq!(c.bundle(&history).unwrap(), bytes);
        let asked = net.asked.lock().unwrap().clone();
        assert_eq!(&asked[..3], &[max, max, max / 2], "the page after the timeout asks half: {asked:?}");
        assert_eq!(asked[3], max, "a fast answer doubles it back: {asked:?}");
    }

    /// Peers that each take `delay` to answer any request, and count the
    /// requests in flight at once.
    struct Slow {
        peers: Vec<PeerRef>,
        delay: Duration,
        in_flight: Mutex<(usize, usize)>,
    }

    impl Network for Slow {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, _: &PeerRef, _: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
            {
                let mut f = self.in_flight.lock().unwrap();
                f.0 += 1;
                f.1 = f.1.max(f.0);
            }
            std::thread::sleep(self.delay);
            self.in_flight.lock().unwrap().0 -= 1;
            Ok(SyncAnswer::Objects(vec![]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            self.peers.clone()
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    /// Round 1: over Tor each round trip takes seconds, and peers asked in
    /// turn made a joiner's agreement take minutes. The peers are asked at
    /// once: a cycle takes one peer's time, not the sum of all of theirs.
    #[test]
    fn the_peers_are_asked_at_once() {
        let ops: Vec<BootstrapPeer> = ["a", "b", "c", "d"].iter().map(|o| bp(o)).collect();
        let peers: Vec<PeerRef> = ops.iter().map(|x| PeerRef(x.peer.to_base58())).collect();
        let delay = Duration::from_millis(300);
        let net = Arc::new(Slow { peers, delay, in_flight: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &ops);
        let t = Instant::now();
        let served = c.served(20_745, 2).unwrap();
        assert_eq!(served.len(), 4);
        // One request each (certificates; none FINAL, so nothing more): in
        // turn, at least 4 x 300 ms.
        assert!(t.elapsed() < delay * 3, "took {:?}", t.elapsed());
        assert_eq!(net.in_flight.lock().unwrap().1, 4, "every peer was asked at the same time");
    }

    /// Round 3: release night's walk asked each peer for the reports of
    /// eight days with no certificate and of the day being signed, a round
    /// trip of seconds each over Tor, every ten minutes. A day a peer holds
    /// no FINAL certificate of costs that peer one request; one with a FINAL
    /// certificate brings its roster and reports too.
    #[test]
    fn a_day_without_a_final_certificate_costs_one_request() {
        use protocol::messages::flags;
        struct Counted {
            peers: Vec<PeerRef>,
            certs: Vec<Vec<u8>>,
            asked: Mutex<Vec<SyncRequest>>,
        }
        impl Network for Counted {
            fn start(
                &self,
                _: Arc<dyn node_api::InboundValidator>,
                _: Arc<dyn node_api::SyncServer>,
            ) -> Result<(), PortError> {
                Ok(())
            }
            fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
                Ok(())
            }
            fn request(&self, _: &PeerRef, r: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
                self.asked.lock().unwrap().push(r.clone());
                Ok(SyncAnswer::Objects(match r {
                    SyncRequest::Objects(ObjectQuery::Certificates(_)) => self.certs.clone(),
                    _ => vec![],
                }))
            }
            fn peers(&self) -> Vec<PeerRef> {
                self.peers.clone()
            }
            fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
                None
            }
            fn status(&self) -> node_api::ports::NetStatus {
                Default::default()
            }
            fn shutdown(&self) {}
        }
        let day = 20_745;
        let cert = |final_: bool| {
            let header = commit::tdh::CycleHeader {
                cycle_day: day,
                boundary: u64::from(day) * 86_400,
                tdh_rule_id: [1; 32],
                cutoff_number: 1,
                cutoff_hash: [2; 32],
                cutoff_timestamp: 1,
                wallet_root: [3; 32],
                wallet_count: 1,
                identity_count: 1,
                total_tdh: 1,
                token_root: [4; 32],
                token_count: 1,
            };
            Certificate {
                cycle_day: day,
                header,
                weight_basis: [5; 32],
                roster_root: [6; 32],
                roster_count: 1,
                w: 1,
                groups: vec![],
                signed_weight: 0,
                raw_signed_tdh: 0,
                raw_registered_tdh: 0,
                network_tdh: 1,
                signing_accounts: 0,
                flags: if final_ { flags::FINAL } else { 0 },
                excluded_accounts: vec![],
            }
            .encode()
            .unwrap()
        };
        let peer = PeerRef("a".into());
        for (certs, want) in [(vec![], 1), (vec![cert(false)], 1), (vec![cert(true)], 3)] {
            let net = Arc::new(Counted { peers: vec![peer.clone()], certs, asked: Mutex::default() });
            let c = HistoryClient::new(net.clone(), &[]);
            let s = c.served_by(&peer, day).unwrap();
            assert_eq!(net.asked.lock().unwrap().len(), want, "{:?}", net.asked.lock().unwrap());
            assert!(s.reports.is_empty() && s.rosters.is_empty());
        }
        // B101: the signers of a day need its certificates and rosters, not
        // its reports: two requests for a FINAL day.
        let net = Arc::new(Counted { peers: vec![peer.clone()], certs: vec![cert(true)], asked: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]);
        assert_eq!(c.signers(day, 1).unwrap().len(), 1);
        let asked = net.asked.lock().unwrap().clone();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(!asked.iter().any(|r| matches!(r, SyncRequest::Objects(ObjectQuery::CycleReports(_)))));
    }

    /// Peers that connect `late` after the network is made; `silent` ones
    /// hold every request for its whole timeout and then fail, the others
    /// answer with nothing after `delay`.
    struct Arriving {
        made: Instant,
        first: Vec<PeerRef>,
        later: Vec<PeerRef>,
        late: Duration,
        silent: Vec<PeerRef>,
        delay: Duration,
        asked: Mutex<Vec<PeerRef>>,
    }

    impl Network for Arriving {
        fn start(
            &self,
            _: Arc<dyn node_api::InboundValidator>,
            _: Arc<dyn node_api::SyncServer>,
        ) -> Result<(), PortError> {
            Ok(())
        }
        fn publish(&self, _: node_api::ports::TopicKind, _: Vec<u8>) -> Result<(), PortError> {
            Ok(())
        }
        fn request(&self, p: &PeerRef, _: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
            self.asked.lock().unwrap().push(p.clone());
            if self.silent.contains(p) {
                std::thread::sleep(timeout);
                return Err(PortError::Unavailable("timeout".into()));
            }
            std::thread::sleep(self.delay);
            Ok(SyncAnswer::Objects(vec![]))
        }
        fn peers(&self) -> Vec<PeerRef> {
            let mut p = self.first.clone();
            if self.made.elapsed() >= self.late {
                p.extend(self.later.iter().cloned());
            }
            p
        }
        fn next_event(&self, _: Duration) -> Option<node_api::ports::NetEvent> {
            None
        }
        fn status(&self) -> node_api::ports::NetStatus {
            Default::default()
        }
        fn shutdown(&self) {}
    }

    fn named(names: &[&str]) -> Vec<PeerRef> {
        names.iter().map(|n| PeerRef((*n).into())).collect()
    }

    /// B101, the rc.6 home joiner: the round asked the one peer connected
    /// 16 s after start, which had stopped answering, and waited about 7
    /// minutes while three more had connected 10 s later. Now the round
    /// asks the peers that connected since it began once its first wait
    /// passes, and ends with their answers; the silent peer counts as asked
    /// and not answered. Scaled: a 5 s timeout, a 300 ms first wait, peers
    /// that connect after 100 ms.
    #[test]
    fn a_round_asks_the_peers_that_connected_since_it_began() {
        let net = Arc::new(Arriving {
            made: Instant::now(),
            first: named(&["dead"]),
            later: named(&["b", "c", "d"]),
            late: Duration::from_millis(100),
            silent: named(&["dead"]),
            delay: Duration::from_millis(20),
            asked: Mutex::default(),
        });
        let c = HistoryClient::new(net.clone(), &[])
            .with_timeout(Duration::from_secs(5))
            .with_first_wait(Duration::from_millis(300));
        let t = Instant::now();
        let served = c.served(20_745, 1).unwrap();
        let took = t.elapsed();
        assert!(took < Duration::from_millis(1_500), "not the silent peer's timeout: {took:?}");
        assert!(took >= Duration::from_millis(300), "the first wait first: {took:?}");
        assert_eq!(served.len(), 4, "the silent peer is in the count");
        assert_eq!(c.answered(), named(&["b", "c", "d"]));
    }

    /// Once the round has the answers it needs, a silent peer holds it up
    /// for the first wait only, and counts as not answered; a round that
    /// needs every answer it can get (two, none of them silent) does not
    /// wait at all.
    #[test]
    fn a_silent_peer_holds_a_round_up_for_the_first_wait_only() {
        let net = Arc::new(Arriving {
            made: Instant::now(),
            first: named(&["dead", "b", "c"]),
            later: vec![],
            late: Duration::ZERO,
            silent: named(&["dead"]),
            delay: Duration::from_millis(20),
            asked: Mutex::default(),
        });
        let c = HistoryClient::new(net.clone(), &[])
            .with_timeout(Duration::from_secs(5))
            .with_first_wait(Duration::from_millis(300));
        for need in [1, 2] {
            let t = Instant::now();
            let served = c.served(20_745, need).unwrap();
            assert!(t.elapsed() < Duration::from_millis(1_500), "need {need}: {:?}", t.elapsed());
            assert_eq!(served.len(), 3);
            assert_eq!(c.answered(), named(&["b", "c"]));
        }
        let Err(PortError::Unavailable(e)) = c.served(20_745, 3) else { panic!("two answers of three") };
        assert_eq!(
            e,
            format!(
                "waiting for 3 peers to serve the history: 2 of the 3 asked answered; 1 {HISTORY_NO_ANSWER_THIS_ROUND}"
            )
        );
        let quick = Arc::new(Arriving {
            made: Instant::now(),
            first: named(&["b", "c"]),
            later: vec![],
            late: Duration::ZERO,
            silent: vec![],
            delay: Duration::from_millis(20),
            asked: Mutex::default(),
        });
        let c = HistoryClient::new(quick, &[]).with_first_wait(Duration::from_secs(5));
        let t = Instant::now();
        assert_eq!(c.served(20_745, 1).unwrap().len(), 2);
        assert!(t.elapsed() < Duration::from_millis(1_000), "every peer answered: {:?}", t.elapsed());
    }

    /// While a bundle downloads its progress is readable (the status's per
    /// mille), and it is cleared when the download ends.
    #[test]
    fn a_download_shows_its_progress_and_clears_it() {
        let history = History { root: [7; 32], count: 20_000 };
        let bytes = bundle_of(20_000);
        let pages = crate::wire::BundlePages::new(Arc::new(bytes.clone()), history).unwrap();
        let net = Arc::new(Pages { peers: vec![PeerRef("good".into())], pages, asked: Mutex::default() });
        let c = Arc::new(HistoryClient::new(net, &[]).with_busy_wait(Duration::from_millis(1)));
        assert_eq!(c.bundle_progress(), None);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let watcher = {
            let (c, seen) = (c.clone(), seen.clone());
            std::thread::spawn(move || {
                for _ in 0..4_000 {
                    if let Some(p) = c.bundle_progress() {
                        seen.lock().unwrap().push(p);
                    }
                    std::thread::sleep(Duration::from_micros(250));
                }
            })
        };
        assert_eq!(c.bundle(&history).unwrap(), bytes);
        watcher.join().unwrap();
        assert_eq!(c.bundle_progress(), None, "cleared once the download ended");
        let seen = seen.lock().unwrap();
        assert!(!seen.is_empty(), "the progress was readable while the pages came");
        assert!(seen.iter().all(|(done, total)| *total == 20_000 && *done <= 20_000));
        assert!(seen.windows(2).all(|w| w[0].0 <= w[1].0), "it only moves forward");
    }

    /// rc.26: a walk the node gave up ends its round at the round's next
    /// wait, though its requests still run to their timeout, and its
    /// download before the next page (a walk that hung kept every later
    /// walk waiting until a restart).
    #[test]
    fn a_given_up_walk_ends_its_round_and_its_download_at_the_next_wait() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let net = Arc::new(Arriving {
            made: Instant::now(),
            first: named(&["dead", "mute"]),
            later: vec![],
            late: Duration::ZERO,
            silent: named(&["dead", "mute"]),
            delay: Duration::ZERO,
            asked: Mutex::default(),
        });
        let c = HistoryClient::new(net, &[])
            .with_timeout(Duration::from_secs(30))
            .with_first_wait(Duration::from_millis(200));
        let given_up = Arc::new(AtomicBool::new(false));
        let flag = given_up.clone();
        c.stop_when(Some(Arc::new(move || flag.load(Ordering::SeqCst))));
        let t = Instant::now();
        std::thread::scope(|s| {
            s.spawn(|| {
                std::thread::sleep(Duration::from_millis(500));
                given_up.store(true, Ordering::SeqCst);
            });
            let r = c.served_or_short(20_745, 1);
            assert!(matches!(&r, Err(HistoryError::Port(PortError::Unavailable(e))) if e == GIVEN_UP), "{r:?}");
        });
        assert!(t.elapsed() < Duration::from_secs(5), "not the requests' timeout: {:?}", t.elapsed());
        c.stop_when(None);
        assert!(!c.stopped(), "the walk's end clears its stop");

        // The download: its stop says true once a page came.
        let history = History { root: [7; 32], count: 20_000 };
        let pages = crate::wire::BundlePages::new(Arc::new(bundle_of(20_000)), history).unwrap();
        let net = Arc::new(Pages { peers: vec![PeerRef("good".into())], pages, asked: Mutex::default() });
        let c = HistoryClient::new(net.clone(), &[]).with_busy_wait(Duration::from_millis(1));
        let seen = net.clone();
        c.stop_when(Some(Arc::new(move || !seen.asked.lock().unwrap().is_empty())));
        let r = c.bundle(&history);
        assert!(matches!(&r, Err(PortError::Unavailable(e)) if e == GIVEN_UP), "{:?}", r.map(|b| b.len()));
        assert_eq!(net.asked.lock().unwrap().len(), 1, "no page after the stop");
        assert_eq!(c.bundle_progress(), None, "cleared");
    }
}
