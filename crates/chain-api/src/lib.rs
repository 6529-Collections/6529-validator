//! The local API's chain routes over the running chain engine: node-api's
//! [`ChainApi`] answered from the driver's read of each pass
//! ([`ChainRead`]) and the API's indexes, where the fake node answers the
//! same routes for the page's own tests.
//!
//! - Reads take the latest [`ChainRead`], whole, and never wait on the
//!   engine: [`awards`], [`chain`], and the network's awards by day,
//!   [`network`].
//! - What only the node's loader knows, the chain's state, its network and
//!   genesis, comes from [`ChainInfo`], which the node gives.
//! - Writes and reads at an arbitrary state key run as API commands on the
//!   driver's thread, within one pass (later commits).
//! - The authorization routes are their own module's ([`authorization`]),
//!   with the node's handles they use in [`authorization::Ports`].
//! - [`words`] holds the refusals' plain words, one table for every route.
//! - The block explorer's routes, search, a block, a transaction and an
//!   account, are [`explorer`]'s; what each operation shows of its body,
//!   one row per operation, is [`tx_ops`]'s, and what each SYSTEM item
//!   shows, one row per kind, [`system_items`]'.
//! - [`api_mode`] is the node's public read-and-submit API on a listener
//!   of its own, for the public chain gateway: off by default, never on a
//!   node with a validator key.
//! - The chain's roster of today (or of the head's day while the head holds
//!   no record of today), which the Network page counts and lists the
//!   validators from, is [`roster`]'s.
//! - The document routes (`/api/v1/chain/id/docs/...`) over the node's
//!   document store, its holder's statement and profile documents, are
//!   [`docs`]'s.
//!
//! A route with no read yet answers by what the node says of its chain
//! ([`no_read`]): 503 while a chain is opening, waiting for T0 or running,
//! since its first pass publishes one, so the page retries and never takes
//! a seated holder for one with no account; 404 only for a node with no
//! chain. A read with no own account is 404 too.

pub mod api_mode;
pub mod authorization;
pub mod awards;
pub mod chain;
pub mod date;
pub mod days;
pub mod docs;
pub mod eth_prove;
pub mod evidence;
pub mod explorer;
pub mod fees;
pub mod held;
pub mod me;
pub mod network;
pub mod roster;
pub mod send;
pub mod storage;
pub mod system_items;
pub mod transfers;
pub mod tx_ops;
pub mod words;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_approval_prove;
#[cfg(test)]
mod tests_eth_prove;
#[cfg(test)]
mod tests_explorer;
#[cfg(test)]
mod tests_network;
#[cfg(test)]
mod tests_system_items;
#[cfg(test)]
mod tests_tx_ops;

use std::sync::Arc;
use std::time::Duration;

use chain_node::read::ports::{OwnReply, OwnStates, Query, Reading};
use chain_node::read::ChainRead;
use node_api::chain::{
    AddressView, AuthorizationDraft, AuthorizationDraftRequest, AuthorizationSubmitted, AuthorizationView, AwardDays,
    AwardsView, ChainApi, ChainApiError, ChainMe, ChainView, FinalizedBundle, FinalizedKeys, FinalizedProof, IdAnswer,
    NetworkBlocks, NetworkDay, NetworkDays, SignedDraft, Submitted, Transfer, TransferDraft, TransferDraftRequest,
    TransferList,
};

pub use chain::ChainInfo;
pub use days::DaysFn;

/// The latest read of the driver: `None` while the engine isn't running or
/// hasn't finished a pass.
pub type ReadFn = Arc<dyn Fn() -> Option<Arc<ChainRead>> + Send + Sync>;

/// What the node's loader knows now.
pub type InfoFn = Arc<dyn Fn() -> ChainInfo + Send + Sync>;

/// Hands a query to the driver: true when its API inbox took it. The node
/// pushes `chain_node::read::ports::command(q)` there.
pub type AskFn = Arc<dyn Fn(Query) -> bool + Send + Sync>;

/// Queues one local read on the driver's API inbox.
pub type FinalizedFn = Arc<dyn Fn(chain_node::read::ports::FinalizedReply) -> bool + Send + Sync>;

pub type EvidenceFn =
    Arc<dyn Fn(Arc<ChainRead>, u64, u64, chain_node::read::ports::EvidenceReply) -> bool + Send + Sync>;

pub type SnapshotFn = Arc<
    dyn Fn(Arc<ChainRead>, chain_node::read::evidence::SnapshotRequest, chain_node::read::ports::SnapshotReply) -> bool
        + Send
        + Sync,
>;

#[derive(Default)]
struct RecordLimit {
    last: Option<std::time::Instant>,
    pending: std::sync::Weak<()>,
}

/// This computer's chain keys and the grant's account, as the node's
/// keystore and grants hold them now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mine {
    /// Each key's id and BLS public key, in the keystore's order.
    pub keys: Vec<(chain_tx::hash::B32, [u8; 48])>,
    /// The account of the grant this computer signs under, when it has
    /// one.
    pub grant: Option<[u8; 20]>,
}

/// What the node's keystore and grants hold now.
pub type MineFn = Arc<dyn Fn() -> Mine + Send + Sync>;

/// Asks the driver's pool for its own records of some txIds, with where
/// they go: true when its API inbox took the ask. The node pushes
/// `chain_node::read::ports::own_states_command(ids, reply)` there.
pub type OwnFn = Arc<dyn Fn(Vec<chain_tx::hash::B32>, OwnStates) -> bool + Send + Sync>;

/// Where the pool's own.log records go.
pub type OwnAllReply = Box<dyn FnOnce(Vec<chain_node::shell::OwnTx>) + Send>;

/// Asks the driver's pool for every own transaction own.log holds
/// (`Pool::own_all`, H15), with where they go: true when its API inbox took
/// the ask. The node pushes a command that answers from `cx.pool()`.
pub type OwnAllFn = Arc<dyn Fn(OwnAllReply) -> bool + Send + Sync>;

/// Why the release's genesis left a wallet out of the first roster, from
/// its genesis files (`Genesis::left_out`, H9's draft A); `None` for a
/// wallet it didn't leave out, or with no genesis or no left-out file.
pub type LeftOutFn = Arc<dyn Fn(&[u8; 20]) -> Option<node_api::chain::LeftOut> + Send + Sync>;

/// Hands signed transaction bytes to the driver for its pool, with where
/// the verdict goes: true when its API inbox took them. The node pushes
/// `chain_node::read::ports::add_own_command(bytes, reply)` there.
pub type SubmitFn = Arc<dyn Fn(Vec<u8>, OwnReply) -> bool + Send + Sync>;

/// The hub the identity routes read (`/api/v1/chain/id/`): API mode's when
/// the node runs it, else the node's own ([`api_mode::Hub::local`]);
/// `None` while the node has neither.
pub type HubFn = Arc<dyn Fn() -> Option<Arc<api_mode::Hub>> + Send + Sync>;

/// How often the document sweep runs once the chain's state is known, and
/// how soon it tries again before then ([`EngineChainApi::spawn_docs_sweep`]).
pub const SWEEP_EVERY: Duration = Duration::from_secs(60 * 60);
pub const SWEEP_RETRY: Duration = Duration::from_secs(60);

/// The identity routes' limits on the local API: a draft's or a submit's
/// body as API mode takes it, and an answer as large as API mode's.
const ID_LIMITS: api_mode::http::Limits = api_mode::http::Limits {
    max_active: 1,
    max_body: 256 * 1024,
    max_response: 8 * 1024 * 1024,
    read: Duration::from_secs(10),
    write: Duration::from_secs(30),
    // The node's own local API is never a frozen snapshot's.
    frozen: None,
};

/// How long a query or a write waits for the driver (node-api's 2 s).
pub const ASK_WAIT: Duration = Duration::from_secs(2);

/// [`ChainApi`] over the running engine.
#[derive(Clone)]
pub struct EngineChainApi {
    read: ReadFn,
    info: InfoFn,
    ask: Option<AskFn>,
    record: Option<(FinalizedFn, Arc<std::sync::Mutex<RecordLimit>>)>,
    evidence: Option<EvidenceFn>,
    snapshot: Option<SnapshotFn>,
    mine: Option<MineFn>,
    submit: Option<SubmitFn>,
    storage: Option<storage::OfferFn>,
    own: Option<OwnFn>,
    own_all: Option<OwnAllFn>,
    left_out: Option<LeftOutFn>,
    /// The send book took back own.log's transfers this run.
    restored: Arc<std::sync::atomic::AtomicBool>,
    books: Arc<send::Books>,
    /// The TXS items of the blocks `/chain/tx` read last.
    items: Arc<explorer::BlockItems>,
    wait: Duration,
    /// The authorization routes' handles; `None` until the node gives them.
    auth: Option<authorization::Ports>,
    /// The TDH days on the chain, as the node reads them; `None` until it
    /// gives them.
    days: Option<DaysFn>,
    /// The identity routes' hub ([`EngineChainApi::with_identity`]).
    identity: Option<HubFn>,
    /// The node's Ethereum source's reads for the prove route and
    /// `eth/held`'s `stateOldest`, and its settings
    /// ([`EngineChainApi::with_eth_proofs`]).
    eth_proofs: Option<eth_prove::ProveSource>,
    /// The node's document store ([`EngineChainApi::with_docs`]).
    docs: Option<Arc<node_api::docs::DocStore>>,
    /// Identities' documents and pictures from IPFS
    /// ([`EngineChainApi::with_content`]).
    content: Option<Arc<node_api::content::Content>>,
}

impl EngineChainApi {
    /// The routes over the reads `read` gives, with the loader's `info`.
    pub fn new(read: ReadFn, info: InfoFn) -> EngineChainApi {
        EngineChainApi {
            read,
            info,
            ask: None,
            record: None,
            evidence: None,
            snapshot: None,
            mine: None,
            submit: None,
            storage: None,
            own: None,
            own_all: None,
            left_out: None,
            restored: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            books: Arc::new(send::Books::default()),
            items: Arc::new(explorer::BlockItems::default()),
            wait: ASK_WAIT,
            auth: None,
            days: None,
            identity: None,
            eth_proofs: None,
            docs: None,
            content: None,
        }
    }

    /// With the node's TDH days on the chain (`GET /chain/days`).
    #[must_use]
    pub fn with_days(mut self, days: DaysFn) -> EngineChainApi {
        self.days = Some(days);
        self
    }

    /// With the hub the identity routes read (`/api/v1/chain/id/`).
    #[must_use]
    pub fn with_identity(mut self, hub: HubFn) -> EngineChainApi {
        self.identity = Some(hub);
        self
    }

    /// With where the prove route (`POST /api/v1/chain/eth/prove`) reads
    /// the node's Ethereum source and its settings when a request comes; it
    /// reads the identity routes' hub for the head.
    #[must_use]
    pub fn with_eth_proofs(mut self, source: eth_prove::ProveSource) -> EngineChainApi {
        self.eth_proofs = Some(source);
        self
    }

    /// With the node's document store, for the document routes
    /// (`/api/v1/chain/id/docs/`, [`docs`]): a profile document's signature
    /// is checked against the identity routes' hub's finalized state.
    #[must_use]
    pub fn with_docs(mut self, store: Arc<node_api::docs::DocStore>) -> EngineChainApi {
        self.docs = Some(store);
        self
    }

    /// With identities' documents and pictures from IPFS, for a document
    /// read that names its identity and for the picture route
    /// ([`docs::ipfs`]).
    #[must_use]
    pub fn with_content(mut self, content: Arc<node_api::content::Content>) -> EngineChainApi {
        self.content = Some(content);
        self
    }

    /// The document sweep ([`docs::sweep`]) over the node's store and the
    /// identity routes' hub's finalized state: how many statement documents
    /// it deleted; `None` with no store, no hub or no state yet.
    pub fn sweep_docs(&self, now: std::time::SystemTime) -> Option<usize> {
        let store = self.docs.as_ref()?;
        let hub = self.identity.as_ref().and_then(|f| f())?;
        docs::sweep(store, &hub, now).map(|gone| gone.len())
    }

    /// Runs [`EngineChainApi::sweep_docs`] on a thread of its own: as soon
    /// as the node knows the chain's state after its start (tried each
    /// [`SWEEP_RETRY`] until then), then each [`SWEEP_EVERY`]. `said` hears
    /// each sweep that deleted something. Nothing to do without a store.
    ///
    /// # Errors
    ///
    /// The thread couldn't be started.
    pub fn spawn_docs_sweep(self: &Arc<Self>, said: Arc<dyn Fn(usize) + Send + Sync>) -> std::io::Result<()> {
        if self.docs.is_none() {
            return Ok(());
        }
        let api = Arc::clone(self);
        std::thread::Builder::new().name("docs sweep".into()).spawn(move || loop {
            let wait = match api.sweep_docs(std::time::SystemTime::now()) {
                Some(n) => {
                    if n > 0 {
                        said(n);
                    }
                    SWEEP_EVERY
                }
                None => SWEEP_RETRY,
            };
            std::thread::sleep(wait);
        })?;
        Ok(())
    }

    /// The routes with the authorization routes' handles.
    #[must_use]
    pub fn with_auth(mut self, ports: authorization::Ports) -> EngineChainApi {
        self.auth = Some(ports);
        self
    }

    /// With the driver's pool's own records, for where a transfer sent
    /// stands before a block holds it.
    #[must_use]
    pub fn with_own(mut self, own: OwnFn) -> EngineChainApi {
        self.own = Some(own);
        self
    }

    /// With the genesis files' left-out list, so the authorization view can
    /// say why the first roster left a wallet out.
    #[must_use]
    pub fn with_left_out(mut self, left_out: LeftOutFn) -> EngineChainApi {
        self.left_out = Some(left_out);
        self
    }

    /// With the driver's pool's own.log, so the send book survives a
    /// restart.
    #[must_use]
    pub fn with_own_all(mut self, own_all: OwnAllFn) -> EngineChainApi {
        self.own_all = Some(own_all);
        self
    }

    /// Once a run, before the send book is read: takes back the transfers
    /// own.log holds that this computer's wallet sent. Until the pool
    /// answers, each call asks again.
    fn restore(&self, read: &ChainRead) {
        use std::sync::atomic::Ordering;
        if self.restored.load(Ordering::Acquire) {
            return;
        }
        let Some(own_all) = self.own_all.as_ref() else { return };
        let Some(wallet) = awards::own_account(read).ok().and_then(|a| a.address) else { return };
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let reply: OwnAllReply = Box::new(move |got| {
            let _ = tx.send(got);
        });
        if own_all(reply) {
            if let Ok(got) = rx.recv_timeout(self.wait) {
                self.books.restore(&got, &wallet);
                self.restored.store(true, Ordering::Release);
            }
        }
    }

    /// Whether the send book may still lack transfers this computer sent:
    /// own.log is wired, the pool hasn't answered for it yet, and the read
    /// has this computer's wallet to take them back for. A transfer the
    /// book doesn't hold may then be one of them: not ready, not "not
    /// found". (Without a wallet nothing is taken back, ever: never short.)
    fn book_short(&self, read: &ChainRead) -> bool {
        self.own_all.is_some()
            && !self.restored.load(std::sync::atomic::Ordering::Acquire)
            && awards::own_account(read).ok().and_then(|a| a.address).is_some()
    }

    /// The transfers this node sent that `read`'s chain doesn't hold,
    /// where the chain's time puts them.
    fn waiting(&self, read: &ChainRead) -> Vec<Transfer> {
        self.restore(read);
        self.books.waiting(read, |id| awards::lock(read).tx(id, read).is_some())
    }

    /// [`Self::waiting`], each waiting one the pool let go for a reason
    /// every pool shares with why ([`send::say_left`]), for the routes the
    /// Send and Awards pages read. It asks the pool only while one waits.
    fn waiting_said(&self, read: &ChainRead) -> Vec<Transfer> {
        let mut rows = self.waiting(read);
        let open = send::waiting_ids(&rows);
        if !open.is_empty() {
            let left = self.books.left(&open, self.left(open.clone()));
            send::say_left(&mut rows, &left);
        }
        rows
    }

    /// The transfers sent that this node's pool let go, from its own
    /// records; none when the pool can't be asked, so each counts as held
    /// and no resend takes its nonce.
    fn dropped(&self) -> std::collections::BTreeSet<chain_tx::hash::B32> {
        self.left(self.books.sent_ids()).unwrap_or_default().into_keys().collect()
    }

    /// Of `ids`, those this node's pool let go, and why, from its own
    /// records; `None` when the pool can't be asked or doesn't answer.
    fn left(
        &self,
        ids: Vec<chain_tx::hash::B32>,
    ) -> Option<std::collections::BTreeMap<chain_tx::hash::B32, chain_node::sm::mempool::Dropped>> {
        let own = self.own.as_ref()?;
        if ids.is_empty() {
            return Some(std::collections::BTreeMap::new());
        }
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let reply: OwnStates = Box::new(move |got| {
            let _ = tx.send(got);
        });
        if !own(ids.clone(), reply) {
            return None;
        }
        let got = rx.recv_timeout(self.wait).ok()?;
        let mut out = std::collections::BTreeMap::new();
        for (id, o) in ids.iter().zip(got) {
            if let Some(chain_node::shell::OwnState::Dropped { why, .. }) = o.map(|o| o.state) {
                out.insert(*id, why);
            }
        }
        Some(out)
    }

    /// Takes back the send book, then answers whether it may be used:
    /// with own.log wired, not until the pool has answered (the C2
    /// review's L-a), so no draft takes a nonce own.log still sends on.
    fn book_ready(&self, read: &ChainRead) -> Result<(), ChainApiError> {
        self.restore(read);
        let restored = self.restored.load(std::sync::atomic::Ordering::Acquire);
        if self.own_all.is_some() && !restored {
            return Err(ChainApiError::Unavailable);
        }
        Ok(())
    }

    /// With the driver's pool, for `POST /transfers`.
    #[must_use]
    pub fn with_submit(mut self, submit: SubmitFn) -> EngineChainApi {
        self.submit = Some(submit);
        self
    }

    /// Explicit local storage offers never use the public submission port.
    #[must_use]
    pub fn with_store_offer(mut self, send: storage::OfferFn) -> EngineChainApi {
        self.storage = Some(send);
        self
    }

    /// With the node's keystore and grants, for `GET /chain/me`.
    #[must_use]
    pub fn with_mine(mut self, mine: MineFn) -> EngineChainApi {
        self.mine = Some(mine);
        self
    }

    /// With the driver's API inbox, for reads at an arbitrary state key.
    #[must_use]
    pub fn with_ask(mut self, ask: AskFn) -> EngineChainApi {
        self.ask = Some(ask);
        self
    }

    /// Opt in to local checkpoint reads. Clones share one limit, including
    /// a command still queued after its caller stopped waiting.
    #[must_use]
    pub fn with_finalized_record(mut self, ask: FinalizedFn) -> EngineChainApi {
        self.record = Some((ask, Default::default()));
        self
    }

    /// Requires an enabled checkpoint reader and shares its gate.
    #[must_use]
    pub fn with_evidence(mut self, ask: EvidenceFn) -> EngineChainApi {
        self.evidence = Some(ask);
        self
    }

    /// One historical read under the same opt-in and rate limit as block pages.
    #[must_use]
    pub fn with_snapshot(mut self, ask: SnapshotFn) -> EngineChainApi {
        self.snapshot = Some(ask);
        self
    }

    fn begin_record(&self) -> Result<(Arc<ChainRead>, Arc<()>), ChainApiError> {
        use node_api::chain::{ChainApiError::Unavailable, ChainState};
        let (_, limit) = self.record.as_ref().ok_or(ChainApiError::NotFound)?;
        if (self.info)().state != ChainState::Live {
            return Err(Unavailable);
        }
        let read = (self.read)().ok_or(Unavailable)?;
        let pending = Arc::new(());
        let mut limit = limit.try_lock().map_err(|_| Unavailable)?;
        if limit.pending.upgrade().is_some() || limit.last.is_some_and(|t| t.elapsed() < Duration::from_secs(1)) {
            return Err(Unavailable);
        }
        limit.pending = Arc::downgrade(&pending);
        limit.last = Some(std::time::Instant::now());
        Ok((read, pending))
    }

    /// `f`'s answer, run on the driver thread within a pass over the
    /// engine as it stands; `Unavailable` with no driver, when its inbox
    /// refuses, or after [`ASK_WAIT`].
    pub fn ask<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Reading<'_>) -> T + Send + 'static,
    ) -> Result<T, ChainApiError> {
        let ask = self.ask.as_ref().ok_or(ChainApiError::Unavailable)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let q: Query = Box::new(move |r| {
            // The caller may have stopped waiting.
            let _ = tx.send(f(r));
        });
        if !ask(q) {
            return Err(ChainApiError::Unavailable);
        }
        rx.recv_timeout(self.wait).map_err(|_| ChainApiError::Unavailable)
    }

    fn read(&self) -> Result<Arc<ChainRead>, ChainApiError> {
        (self.read)().ok_or_else(|| no_read(&(self.info)()))
    }
}

/// A route's answer when the driver has published no read yet. A node
/// with no chain, no genesis in this release or the chain turned off in
/// config.toml, has nothing to show: 404, the page's empty state. Any other
/// chain is opening (a start's replay, after an update too), waiting for T0,
/// running before its first pass, or stopped with its state unknown here:
/// 503, the engine not answering yet, so the page retries and never reads
/// a seated holder as one with no account.
pub fn no_read(info: &ChainInfo) -> ChainApiError {
    use node_api::chain::{ChainReason, ChainState};
    let off_by_config = info.state == ChainState::Off && info.reason == Some(ChainReason::Config);
    if info.network_id.is_none() || off_by_config {
        ChainApiError::NotFound
    } else {
        ChainApiError::Unavailable
    }
}

/// Whether the chain takes a transfer drafted on this computer now: live,
/// or live with no peer; catching up is 503 (the engine can't answer
/// within its time), any other state 400, as the fake node gives them.
fn taking_transfers(state: node_api::chain::ChainState) -> Result<(), ChainApiError> {
    use node_api::chain::ChainState::{CatchingUp, Live, NoPeers};
    match state {
        Live | NoPeers => Ok(()),
        CatchingUp => Err(ChainApiError::Unavailable),
        _ => Err(ChainApiError::BadRequest("the chain isn't taking transfers on this computer".into())),
    }
}

impl EngineChainApi {
    /// `draft_transfer` for this computer's wallet signing with `key_type`:
    /// 1, or 5 (a P-256 key) or 6 (a passkey) where the rule version lists
    /// them (rule version 9, `send::draft_as`): the request's `key_type`.
    pub fn draft_transfer_as(
        &self,
        request: TransferDraftRequest,
        key_type: u8,
    ) -> Result<TransferDraft, ChainApiError> {
        let info = (self.info)();
        if info.network_id.is_none() {
            return Err(ChainApiError::Refused(node_api::chain::Refusal::not_open()));
        }
        taking_transfers(info.state)?;
        let _write = self.books.begin_write()?;
        let read = self.read()?;
        awards::own_account(&read)?.address.ok_or(ChainApiError::NotFound)?;
        self.book_ready(&read)?;
        let dropped = self.dropped();
        let on_chain = |id: &chain_tx::hash::B32| awards::lock(&read).tx(id, &*read).is_some();
        let is_dropped = |id: &chain_tx::hash::B32| dropped.contains(id);
        let seen = send::Seen { on_chain: &on_chain, dropped: &is_dropped };
        // Fee mode 1: step 9's sponsor checks over the head's state, at the
        // next slot's time and base fees, on the driver thread.
        let check = |tx: chain_tx::envelope::SignedTx, bound: u64| {
            let slot = read.head.slot.saturating_add(1);
            let rules = read.schedule.rules_at(slot).ok_or(ChainApiError::Unavailable)?.clone();
            let now = read.schedule.slot_start_ms(slot).unwrap_or(read.at_ms);
            let base = read.base_fees.clone();
            // For 0x0309's words: the operation, its mode and the modes the
            // rule set opens for its signer.
            let (op, mode) = (tx.op_type, tx.header.fee_mode);
            let modes = if tx.header.principal == chain_tx::hash::ZERO32 {
                rules.pre_identity_fee_modes.clone()
            } else {
                rules.fee_modes.clone()
            };
            let checked = self.ask(move |r| {
                let fee_rules = chain_node::read::fee_rules_of(&rules)?;
                Some(api_mode::draft::sponsor_check(r.head, &rules, &fee_rules, &base, now, &tx, bound, (&[], &[])))
            })?;
            match checked {
                Some(Ok(sponsor)) => Ok(sponsor),
                Some(Err(chain_exec::Fail::Rule(r))) => {
                    Err(ChainApiError::Refused(words::sponsor_refusal(&r, op, mode, &modes)))
                }
                Some(Err(chain_exec::Fail::Stop(_))) | None => Err(ChainApiError::Unavailable),
            }
        };
        send::draft_as(&self.books, &read, &info, &request, key_type, &seen, &check)
    }

    /// `submit_transfer` with the signature entry's `proof` (`0x` hex), which a
    /// keyType 5 or 6 draft needs and a keyType 1 draft refuses
    /// (`send::prepare_with`): the request's `proof`.
    pub fn submit_transfer_with_proof(
        &self,
        signed: SignedDraft,
        proof: Option<&str>,
    ) -> Result<Submitted, ChainApiError> {
        let info = (self.info)();
        if info.network_id.is_none() {
            return Err(ChainApiError::Refused(node_api::chain::Refusal::not_open()));
        }
        if info.state == node_api::chain::ChainState::CatchingUp {
            return Err(ChainApiError::Unavailable);
        }
        let write = self.books.begin_write()?;
        let read = self.read()?;
        awards::own_account(&read)?.address.ok_or(ChainApiError::NotFound)?;
        self.book_ready(&read)?;
        let dropped = self.dropped();
        let on_chain = |id: &chain_tx::hash::B32| awards::lock(&read).tx(id, &*read).is_some();
        let is_dropped = |id: &chain_tx::hash::B32| dropped.contains(id);
        let seen = send::Seen { on_chain: &on_chain, dropped: &is_dropped };
        let mut out = match send::prepare_with(&self.books, &read, &signed.draft_id, &signed.signature, proof, &seen)? {
            Ok(t) => t,
            Err(again) => return Ok(again),
        };
        let submit = self.submit.as_ref().ok_or(ChainApiError::Unavailable)?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let reply: OwnReply = Box::new(move |verdict| {
            let _ = tx.send(verdict);
        });
        let bytes = std::mem::take(&mut out.bytes);
        if !submit(bytes, write.reply(out, read.at_ms, reply)) {
            return Err(ChainApiError::Unavailable);
        }
        match rx.recv_timeout(self.wait).map_err(|_| ChainApiError::Unavailable)? {
            None => Err(ChainApiError::Unavailable),
            // The shell words only its own refusals (0x0382: a full queue,
            // or own.log unable to save it); every other code is P61's,
            // worded from words.rs (H15, 11 Nov).
            Some(Err(refused)) => {
                let window = read.schedule.rules_at(read.head.slot.saturating_add(1)).map(|r| r.nonce_window);
                Err(ChainApiError::Refused(words::pool_refusal(&refused.reject, refused.words, window)))
            }
            Some(Ok(added)) => Ok(Submitted { id: node_api::hex::h32(&added.tx_id) }),
        }
    }
}

impl ChainApi for EngineChainApi {
    fn chain(&self) -> ChainView {
        chain::view(&(self.info)(), (self.read)().as_deref())
    }

    fn finalized_record(&self) -> Result<String, ChainApiError> {
        use node_api::chain::{ChainApiError::Unavailable, ChainState};
        let (ask, _) = self.record.as_ref().ok_or(ChainApiError::NotFound)?;
        let (_, pending) = self.begin_record()?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if !ask(Box::new(move |bytes| {
            let _ = tx.try_send(bytes);
            drop(pending);
        })) {
            return Err(Unavailable);
        }
        let bytes = rx.recv_timeout(self.wait).map_err(|_| Unavailable)?.ok_or(Unavailable)?;
        if (self.info)().state != ChainState::Live {
            return Err(Unavailable);
        }
        Ok(chain_tx::hash::hex(&bytes))
    }

    fn evidence_blocks(
        &self,
        range: node_api::chain::EvidenceRange,
    ) -> Result<node_api::chain::EvidenceBlocks, ChainApiError> {
        use chain_tx::hash::hex;
        use node_api::chain::{ChainApiError::Unavailable, ChainState, EvidenceBlocks};
        let ask = self.evidence.as_ref().ok_or(ChainApiError::NotFound)?;
        let (read, pending) = self.begin_record()?;
        let (from, limit) = range.bounds();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        if !ask(
            Arc::clone(&read),
            from,
            limit,
            Box::new(move |page| {
                let _ = tx.try_send(page);
                drop(pending);
            }),
        ) {
            return Err(Unavailable);
        }
        let page = rx.recv_timeout(self.wait).map_err(|_| Unavailable)?.ok_or(Unavailable)?;
        let r = page.checked(from, limit).ok_or(Unavailable)?;
        let answer = EvidenceBlocks {
            record: hex(&page.record),
            tip_height: page.tip_height,
            tip_root: hex(&page.tip_root),
            blocks: page.blocks.iter().map(|b| hex(b)).collect(),
        };
        let latest = (self.read)().ok_or(Unavailable)?;
        let info = (self.info)();
        if info.state != ChainState::Live
            || info.network_id != Some(r.header.network_id)
            || latest.head != read.head
            || latest.finalized != read.finalized
            || (page.tip_root, page.tip_height) != (read.head.root, read.head.height)
            || (r.root, r.header.height, r.header.slot)
                != (read.finalized.root, read.finalized.height, read.finalized.slot)
        {
            return Err(Unavailable);
        }
        Ok(answer)
    }

    fn evidence_state(
        &self,
        at: &node_api::chain::EvidenceAt,
    ) -> Result<node_api::chain::EvidenceState, node_api::chain::EvidenceError> {
        evidence::read(self, at)
    }

    fn finalized_proofs(&self, keys: &FinalizedKeys) -> Result<FinalizedBundle, ChainApiError> {
        use chain_block::finalized::Record;
        use chain_tx::hash::{hex, unhex};
        use node_api::chain::{ChainApiError::Unavailable, ChainState};

        // Use the same opt-in, rate limit and driver read as a record alone.
        // Prove off the driver thread, on one immutable finalized snapshot.
        let record = self.finalized_record()?;
        let r = unhex(&record).and_then(|b| Record::decode(&b)).ok_or(Unavailable)?;
        let current = || self.identity.as_ref().and_then(|f| f()).and_then(|hub| hub.views()).ok_or(Unavailable);
        let views = current()?;
        let side = &views.finalized;
        let at = api_mode::Point { root: r.root, height: r.header.height, slot: r.header.slot, time_ms: r.time_ms };
        if views.network_id != r.header.network_id || side.at != at {
            return Err(Unavailable);
        }
        if let Some(b) = &side.binding {
            if b.header_version != chain_tx::block::HEADER_VERSION
                || b.header_fields_hash != r.header.fields_hash()
                || b.fields != r.commitment
            {
                return Err(Unavailable);
            }
        }
        let mut proofs = Vec::with_capacity(keys.keys().len());
        for key in keys.keys() {
            let bytes = unhex(key).ok_or(Unavailable)?;
            let proof = r.state_proof(&side.state, &bytes).ok_or(Unavailable)?;
            proofs.push(FinalizedProof {
                key: key.clone(),
                member: proof.proof.value.is_some(),
                state_proof: hex(&proof.encode()),
            });
        }
        let latest = current()?;
        let info = (self.info)();
        if latest.finalized.at != at
            || latest.network_id != r.header.network_id
            || info.network_id != Some(r.header.network_id)
            || info.state != ChainState::Live
        {
            return Err(Unavailable);
        }
        Ok(FinalizedBundle { record, proofs })
    }

    fn awards(&self) -> Result<AwardsView, ChainApiError> {
        awards::view(&*self.read()?, &(self.info)())
    }

    fn award_days(&self, from: Option<u32>, to: Option<u32>) -> Result<AwardDays, ChainApiError> {
        awards::days(&*self.read()?, &(self.info)(), from, to)
    }

    fn network_days(&self, from: Option<u32>, to: Option<u32>, limit: u32) -> Result<NetworkDays, ChainApiError> {
        network::days(&*self.read()?, &(self.info)(), from, to, limit)
    }

    fn network_day(&self, day: u32, after: u32, limit: u32) -> Result<NetworkDay, ChainApiError> {
        network::day(&*self.read()?, &(self.info)(), day, after, limit)
    }

    fn network_blocks(
        &self,
        day: u32,
        after_slot: Option<u64>,
        limit: u32,
        proposer: Option<&str>,
    ) -> Result<NetworkBlocks, ChainApiError> {
        let proposer = proposer.map(explorer::account_word).transpose()?;
        network::blocks_by(&*self.read()?, &(self.info)(), day, after_slot, limit, proposer.as_ref())
    }

    fn transfers(&self, before: Option<&str>, limit: usize) -> Result<TransferList, ChainApiError> {
        let read = self.read()?;
        let waiting = self.waiting_said(&read);
        transfers::list(&read, &waiting, before, limit)
    }

    fn transfer(&self, id: &str) -> Result<Transfer, ChainApiError> {
        let read = self.read()?;
        match transfers::one(&read, id) {
            Err(ChainApiError::NotFound) => {
                let id = id.trim().to_ascii_lowercase();
                match self.waiting_said(&read).into_iter().find(|t| t.id == id) {
                    Some(t) => Ok(t),
                    None if self.book_short(&read) => Err(ChainApiError::Unavailable),
                    None => Err(ChainApiError::NotFound),
                }
            }
            other => other,
        }
    }

    fn address(&self, address: &str) -> Result<AddressView, ChainApiError> {
        let a = transfers::parse_address(address)?;
        let mut view = transfers::address(&*self.read()?, &a)?;
        view.signed = self.ask(move |r| transfers::address_signed(r.head, &a))?.ok_or(ChainApiError::Unavailable)?;
        Ok(view)
    }

    fn draft_transfer(&self, request: TransferDraftRequest) -> Result<TransferDraft, ChainApiError> {
        let key_type = request.key_type.unwrap_or(1);
        self.draft_transfer_as(request, key_type)
    }

    fn submit_transfer(&self, signed: SignedDraft) -> Result<Submitted, ChainApiError> {
        let proof = signed.proof.clone();
        self.submit_transfer_with_proof(signed, proof.as_deref())
    }

    fn offer_storage(
        &self,
        offer: node_api::chain::StorageOffer,
    ) -> Result<node_api::chain::StorageQueued, ChainApiError> {
        storage::offer(self.storage.as_ref(), offer)
    }

    fn me(&self) -> Result<ChainMe, ChainApiError> {
        let mine = self.mine.as_ref().ok_or(ChainApiError::Unavailable)?;
        Ok(me::view(&mine(), (self.read)().as_deref()))
    }

    /// With no network announced there is no authorization to show
    /// (authorization.rs): 404. Otherwise 404 means one thing only, that
    /// the head's state holds no authorization of the wallet. Whatever
    /// keeps the node from reading that state, no read yet (just after a
    /// start, the engine off, before its first pass), a head day it can't
    /// place, a roster list it lacks, or a driver that doesn't answer, is
    /// 503, "unknown, retrying": the page asks again and never offers a
    /// first signature on it (the cut gate's rule).
    fn authorization(&self, wallet: &str) -> Result<AuthorizationView, ChainApiError> {
        let info = (self.info)();
        authorization::open_network(&info).map_err(|_| ChainApiError::NotFound)?;
        let w: [u8; 20] = chain_tx::hash::unhex(wallet)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| ChainApiError::BadRequest(format!("{wallet}: not a 20-byte address")))?;
        let read = (self.read)().ok_or(ChainApiError::Unavailable)?;
        let day = read
            .schedule
            .cycle_day(read.head.slot)
            .and_then(|d| u32::try_from(d).ok())
            .ok_or(ChainApiError::Unavailable)?;
        let seat = self.ask(move |r| authorization::seat(r, day, &w))?.map_err(|_| ChainApiError::Unavailable)?;
        let Some(seat) = seat else {
            // No authorization on the chain. A wallet the genesis left out
            // of the first roster says why (200, state none); any other is
            // 404.
            let left_out = self.left_out.as_ref().and_then(|f| f(&w));
            return left_out.map(|lo| authorization::left_out_view(&w, lo)).ok_or(ChainApiError::NotFound);
        };
        let own = read.own.clone();
        let name = move |kid: &chain_tx::hash::B32| {
            own.iter().flat_map(|a| a.keys.iter()).find(|k| k.key_id == *kid).and_then(|k| k.name.clone())
        };
        Ok(authorization::seated_view(&w, &seat, info.start_day, &name))
    }

    fn draft_authorization(&self, _request: AuthorizationDraftRequest) -> Result<AuthorizationDraft, ChainApiError> {
        authorization::open_network(&(self.info)())?;
        // The draft comes with H13's next commit, over H11's KeyRing.
        Err(ChainApiError::Unavailable)
    }

    fn submit_authorization(&self, _signed: SignedDraft) -> Result<AuthorizationSubmitted, ChainApiError> {
        authorization::open_network(&(self.info)())?;
        // The submit comes with the draft it signs.
        Err(ChainApiError::Unavailable)
    }

    fn find(&self, q: &str) -> Result<node_api::chain::Find, ChainApiError> {
        let read = self.read()?;
        let waiting = self.waiting(&read);
        explorer::find(self, read, &(self.info)(), &waiting, q)
    }

    fn block(&self, id: &node_api::chain::BlockId) -> Result<node_api::chain::ChainBlock, ChainApiError> {
        let mut b = explorer::block(self, self.read()?, &(self.info)(), id)?;
        explorer::name_assets(self, b.transactions.iter_mut());
        Ok(b)
    }

    fn tx(&self, id: &str) -> Result<node_api::chain::TxView, ChainApiError> {
        let read = self.read()?;
        let waiting = self.waiting(&read);
        let items = |root: &chain_tx::hash::B32| explorer::block_items(self, &self.items, root);
        match explorer::tx(&read, &(self.info)(), &waiting, &|id| self.books.nonce_of(id), &items, id) {
            Ok(mut v) => {
                explorer::name_assets(self, std::iter::once(&mut v.tx));
                Ok(v)
            }
            Err(ChainApiError::NotFound) if self.book_short(&read) => Err(ChainApiError::Unavailable),
            Err(e) => Err(e),
        }
    }

    fn account(&self, account: &str) -> Result<node_api::chain::ChainAccount, ChainApiError> {
        explorer::account(self, self.read()?, &(self.info)(), account)
    }

    fn account_transfers(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<TransferList, ChainApiError> {
        let read = self.read()?;
        let waiting = self.waiting(&read);
        explorer::account_transfers(&read, &waiting, account, before, limit)
    }

    fn account_txs(
        &self,
        account: &str,
        before: Option<&str>,
        limit: usize,
    ) -> Result<node_api::chain::TxList, ChainApiError> {
        let read = self.read()?;
        let waiting = self.waiting(&read);
        let nonce_of = |id: &chain_tx::hash::B32| self.books.nonce_of(id);
        let mut list = explorer::account_txs(&read, &(self.info)(), &waiting, &nonce_of, account, before, limit)?;
        explorer::name_assets(self, list.transactions.iter_mut());
        Ok(list)
    }

    fn chain_days(&self) -> Result<node_api::chain::ChainDays, ChainApiError> {
        let catching_up = (self.info)().state == node_api::chain::ChainState::CatchingUp;
        Ok(days::view(&*self.read()?, self.days.as_ref(), catching_up))
    }

    fn identity_route(&self, method: &str, route: &str, query: &[(String, String)], body: &[u8]) -> IdAnswer {
        let Some(hub) = self.identity.as_ref().and_then(|f| f()) else {
            return IdAnswer::error(404, "not_found", "the 6529 chain's identities aren't read on this computer");
        };
        let a = identity_answer(&hub, method, route, query, body);
        // The Ethereum blocks held, with the oldest whose state this
        // computer's own source can prove, and whether it proves state at
        // the finalized block at all.
        if method == "GET" && route.trim_end_matches('/') == "eth/held" {
            let source = self.eth_proofs.as_ref();
            return eth_prove::with_state_oldest(
                a,
                eth_prove::state_oldest_now(source),
                eth_prove::proof_window_now(source),
            );
        }
        a
    }

    fn eth_prove(&self, body: &[u8]) -> IdAnswer {
        let Some(h) = self.eth_proofs.as_ref().and_then(|f| f()) else {
            return IdAnswer::error(503, "source_unavailable", "this computer reads no Ethereum proofs");
        };
        let Some(hub) = self.identity.as_ref().and_then(|f| f()) else {
            return IdAnswer::error(503, "source_unavailable", "no chain state yet");
        };
        eth_prove::answer(&hub, &*h.proofs, h.settings.limits, body)
    }

    fn docs_route(&self, method: &str, route: &str, body: &[u8]) -> IdAnswer {
        let hub = self.identity.as_ref().and_then(|f| f());
        docs::answer(self.docs.as_deref(), hub.as_deref(), method, route, body)
    }

    fn docs_read(&self, route: &str, query: &[(String, String)]) -> IdAnswer {
        let hub = self.identity.as_ref().and_then(|f| f());
        docs::ipfs::read(self.docs.as_deref(), hub.as_deref(), self.content.as_deref(), route, query)
    }

    fn media(&self, id: &str) -> node_api::chain::MediaAnswer {
        docs::ipfs::media(self.content.as_deref(), id)
    }

    /// Today's Roster record and list, or the head's day's while the head
    /// holds no record of today ([`roster::served`]), read on the driver's
    /// thread at its next pass: 503 while it can't be asked, or can't read
    /// them.
    fn roster(&self) -> Result<node_api::chain::ChainRoster, ChainApiError> {
        let read = self.read()?;
        let (clock, head) = (roster::clock_day(&read), roster::head_day(&read));
        let (day, held) = self
            .ask(move |r| roster::served(r.head, r.rosters, clock, head).ok())?
            .ok_or(ChainApiError::Unavailable)?;
        Ok(roster::view(&read, &(self.info)(), day, held))
    }
}

/// API mode's answer to `method /v1/{route}` over `hub`: the local API's
/// identity routes, so the holder's screen, `validator identity` and the
/// gateway read the same shapes from the same code.
pub fn identity_answer(
    hub: &api_mode::Hub,
    method: &str,
    route: &str,
    query: &[(String, String)],
    body: &[u8],
) -> IdAnswer {
    let req = api_mode::http::Request {
        method: method.to_string(),
        path: format!("/v1/{route}"),
        query: query.to_vec(),
        headers: Vec::new(),
        body: body.to_vec(),
        peer: None,
    };
    let r = api_mode::routes::handle(hub, &req, &ID_LIMITS);
    IdAnswer { status: r.status, body: r.body }
}
