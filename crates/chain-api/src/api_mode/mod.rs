//! API mode: the node's public read-and-submit API (MIGRATION-PLAN 7), on
//! a listener of its own, for the public chain gateway and 6529.io's
//! readers. The routes, their request and response shapes, are in
//! `GATEWAY-API.md` (identity scratch) and in [`routes`]'s doc.
//!
//! - **Off by default**, and only on a node that holds no validator key:
//!   the node refuses to start it beside a signing key ([`refuse_keys`]).
//!   No route reaches a key, an admin token or a session; nothing here
//!   signs.
//! - **Reads never touch the driver's state.** Once a pass, when the head
//!   or the finalized block moved, the read tap ([`taps::ReadTap`]) takes a
//!   fork of the head's state and of the finalized block's state
//!   (`State::fork`, a pointer copy that shares every node) and publishes
//!   both as one [`Views`]. A route reads a fork on its own thread, whole
//!   and consistent, stamped with the height it reads at and the node's
//!   finalized and head heights. `?at=finalized` is the default;
//!   `?at=head` reads the head's fork. Only the store's block bytes are
//!   the driver's alone: a transaction list ([`txs`]) asks its thread for
//!   a page's blocks in one ask ([`Hub::set_ask`]), at most
//!   [`ASKS_WAITING`] asks waiting at once, and keeps their items a while.
//! - **The change feed** ([`feed`]): the index tap ([`taps::IndexTap`])
//!   takes each kept block's writes in the feed's families from its
//!   execution, and hands each finalized block's to the feed's writer in
//!   height order, which appends them to `feed.log` and keeps the
//!   membership at each day's cutoff height (INTERFACES 9.3).
//! - **TDH**: the read tap copies the finalized state's current TDH day's
//!   lists once per day ([`TdhHeld`]), so the TDH routes and the level
//!   read them off the driver too.
//! - **Validators by day**: the read tap copies each day's list of
//!   validators the views' states name off the node's store once
//!   ([`validator_days`]), for `/v1/validators/days/{day}`.
//! - **Two POSTs**: `/v1/draft` builds the EIP-712 typed data and the
//!   unsigned envelope of any operation the rule version at the head
//!   admits, from chain-tx's schema table; `/v1/submit` judges a signed
//!   operation's steps 1 to 7 here, then hands it to the driver's pool as a
//!   relayed copy (never own.log), which gossips it ([`draft`]). And
//!   `/v1/eth/prove`, rule version 13's drafts that put an Ethereum fact on
//!   the chain from the node's own Ethereum source
//!   ([`crate::eth_prove::api_mode_answer`]).
//! - **Limits**: at most [`Config::max_active`] connections at once (503
//!   past it), a request head of 16 KiB, a body of [`Config::max_body`],
//!   an answer of [`Config::max_response`], every list paged with a cursor.
//!   CORS is open for GET. Rate limits per client are the gateway's (WAF),
//!   except `/v1/eth/prove`'s, which reads Ethereum's servers for each
//!   request: its own per client a minute and a day
//!   ([`crate::eth_prove::RateCounts`], `[chain.eth_prove]`).

pub mod approvals;
pub mod draft;
pub mod escrows;
pub mod feed;
pub mod held;
pub mod http;
pub mod json;
pub mod key_days;
pub mod keys;
pub mod models;
pub mod policy;
pub mod private_groups;
pub mod proposals;
pub mod providers;
pub mod ptdh;
pub mod reads;
pub mod routes;
pub mod sponsors;
pub mod taps;
mod tdh_profiles;
pub mod txs;
pub mod validator_days;
pub mod validators;
mod wallet_committee;
pub mod wallets;
pub mod waves;

#[cfg(test)]
mod tests;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};

use chain_exec::tdh::{DayLists, HeldLists, TdhLeaf};
use chain_node::engine::daily::days::TokenRow;
use chain_node::engine::daily::details::Details;
use chain_node::engine::daily::profiles::Snapshot;
use chain_node::read::ports::{Holds, OwnReply};
use chain_state::{State, StateCommitment};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

/// API mode's settings (`[chain.api]` in config.toml).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The listener's address: the gateway's private network side.
    pub listen: SocketAddr,
    /// Where the feed and the day memberships live (`<data>/chain/api`).
    pub dir: PathBuf,
    /// Connections served at once; more are answered 503.
    pub max_active: usize,
    /// The largest request body (a submit's signed bytes, a draft's body).
    pub max_body: usize,
    /// The largest answer; a list asked past it is refused 413, so the
    /// reader asks a smaller page.
    pub max_response: usize,
    /// A frozen snapshot's height ([`Hub::freeze`]): every answer the
    /// listener writes, on every route and every refusal, carries
    /// [`FROZEN_HEADER`] with it, so a recording never passes for a live
    /// node. `None` for a live node.
    pub frozen: Option<u64>,
}

/// The header every answer of a frozen snapshot carries: its height.
pub const FROZEN_HEADER: &str = "X-6529-Frozen";

impl Config {
    /// The shipped limits on `listen`, with its files under `dir`.
    pub fn new(listen: SocketAddr, dir: PathBuf) -> Config {
        Config { listen, dir, max_active: 256, max_body: 256 * 1024, max_response: 8 * 1024 * 1024, frozen: None }
    }
}

/// Why API mode doesn't start.
pub fn refuse_keys(has_keys: bool) -> Result<(), String> {
    if has_keys {
        return Err("API mode runs only on a node that holds no validator key; this node's keystore holds one".into());
    }
    Ok(())
}

/// A block's place, as every answer is stamped with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Point {
    pub height: u64,
    pub slot: u64,
    pub root: B32,
    /// Its slot's start, Unix ms: the block time a read takes for expiry.
    pub time_ms: u64,
}

/// What binds a state's two tree roots to its block's root (CHAIN-SPEC
/// 4.6's StateProof head): the block's header version, its
/// headerFieldsHash and its StateCommitment's fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binding {
    pub header_version: u16,
    pub header_fields_hash: B32,
    pub fields: StateCommitment,
}

/// One block's post-state as a read sees it.
#[derive(Debug)]
pub struct Side {
    /// A fork of the engine's state: owned, read on any thread.
    pub state: State,
    pub at: Point,
    /// `None` for a finalized block this node never held above the
    /// finalized one (a start's), until finalization moves.
    pub binding: Option<Binding>,
}

/// The two states a read picks from, taken together in one pass.
#[derive(Debug)]
pub struct Views {
    pub head: Side,
    pub finalized: Side,
    /// The blocks above the finalized one on the head's branch, in height
    /// order, the first [`HEAD_BLOCKS`] of them, each with its writes in the
    /// feed's families: what `/v1/feed?at=head` serves past the finalized
    /// height. Empty in a frozen snapshot.
    pub above: Vec<Arc<feed::HeadBlock>>,
    pub schedule: Arc<Schedule>,
    pub network_id: B32,
    /// The pass's protocol time, Unix ms.
    pub made_ms: u64,
}

/// A TDH day's lists, copied off the engine once, and its identity list
/// (the wallet list by cid), built on first read.
#[derive(Debug)]
pub struct TdhHeld {
    pub day: u32,
    pub roots: DayLists,
    /// The engine's lists of this day alone: `TdhInputs` for the level.
    pub lists: Arc<HeldLists>,
    identities: OnceLock<Vec<IdentityRow>>,
}

/// One cluster of a TDH day: its cid, its TDH and its wallets ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityRow {
    pub cid: B32,
    pub identity_tdh: u64,
    pub wallets: Vec<[u8; 20]>,
}

impl TdhHeld {
    /// Day `day`'s lists out of `all`; `None` when `all` doesn't hold it.
    pub fn of(all: &HeldLists, day: u32) -> Option<TdhHeld> {
        let roots = all.roots(day)?;
        let mut lists = all.clone();
        lists.retain(|d, _| d == day);
        Some(TdhHeld { day, roots, lists: Arc::new(lists), identities: OnceLock::new() })
    }

    pub fn leaves(&self) -> &[TdhLeaf] {
        self.lists.leaves(self.day).unwrap_or(&[])
    }

    /// The day's clusters, ascending by cid.
    pub fn identities(&self) -> &[IdentityRow] {
        self.identities.get_or_init(|| {
            let mut by: std::collections::BTreeMap<B32, IdentityRow> = std::collections::BTreeMap::new();
            for l in self.leaves() {
                let row = by.entry(l.cid).or_insert_with(|| IdentityRow {
                    cid: l.cid,
                    identity_tdh: l.identity_tdh,
                    wallets: Vec::new(),
                });
                row.wallets.push(l.wallet);
            }
            by.into_values().collect()
        })
    }
}

/// Hands signed bytes to the driver's pool as a relayed copy: true when
/// its API inbox took them. The node pushes
/// `chain_node::read::ports::add_relayed_command(bytes, reply)` there.
pub type RelayFn = Arc<dyn Fn(Vec<u8>, OwnReply) -> bool + Send + Sync>;

/// Asks the driver's pool whether it holds txIds: true when its API inbox
/// took the ask (`chain_node::read::ports::holds_command`).
pub type HoldsFn = Arc<dyn Fn(Vec<B32>, Holds) -> bool + Send + Sync>;

/// The node's handles API mode reaches the driver with.
#[derive(Clone)]
pub struct Driver {
    pub relay: RelayFn,
    pub holds: HoldsFn,
    /// The latest read, for a transaction's place in the index.
    pub read: crate::ReadFn,
}

/// Counters for `/v1/status`.
#[derive(Debug, Default)]
pub struct Counts {
    pub requests: AtomicU64,
    pub busy: AtomicU64,
    pub submitted: AtomicU64,
    pub relayed: AtomicU64,
}

/// What the taps write and the routes read.
pub struct Hub {
    /// The latest views, newest last, at most [`RECENT_VIEWS`]: a read
    /// pinned to a height (`?height=`) takes the one that holds it.
    views: RwLock<std::collections::VecDeque<Arc<Views>>>,
    /// The TDH days copied, newest last, at most [`TDH_LISTS_KEPT`].
    tdh: RwLock<Vec<Arc<TdhHeld>>>,
    /// The days' lists of validators copied ([`validator_days::copy`]), at
    /// most [`ROSTER_LISTS_KEPT`].
    rosters: RwLock<Vec<Arc<validator_days::RosterHeld>>>,
    pub feed: feed::Feed,
    driver: RwLock<Option<Driver>>,
    wallet_check: RwLock<Option<wallet_committee::WalletAsk>>,
    pub counts: Counts,
    /// The LegacyId map ([`reads::legacy_ids`]) and the IdentityImport
    /// record it was built under.
    legacy: Mutex<Option<LegacyHeld>>,
    /// The payer index of the states read last ([`Hub::payers`]), each by
    /// its two roots, the newest read first.
    payers: Mutex<Vec<PayersHeld>>,
    /// The identities by level ([`Ranked`]), and one rebuild at a time.
    ranked: RwLock<Option<Arc<Ranked>>>,
    ranking: Mutex<()>,
    /// The driver's last pass: its slot, and when it ran here.
    last_pass: Mutex<Option<(u64, std::time::Instant)>>,
    /// API-only calculation records checked against the applied day.
    details: RwLock<Option<DetailsFn>>,
    /// Exact daily profile snapshots published only after finalization.
    profiles: RwLock<Option<ProfilesFn>>,
    /// Where a TDH day's token rows come from ([`Hub::set_tokens`]), and the
    /// days read, newest last, at most [`TDH_DAYS_KEPT`].
    tokens: RwLock<Option<TokensFn>>,
    tokens_read: Mutex<Vec<TokensHeld>>,
    /// The identities file this node's chain imports, from its start check,
    /// and its identities by principal id, built on first read.
    plan: OnceLock<Imported>,
    /// The most views kept: [`RECENT_VIEWS`] for API mode, [`LOCAL_VIEWS`]
    /// for a node's own hub.
    keep: usize,
    /// Rule version 7's caches: the imported objects' legacy ids and the
    /// index of what the chain keys no other way.
    pub waves: waves::Caches,
    /// The chain's tag, the first 8 bytes of `chainActivationId`.
    chain_tag: OnceLock<[u8; 8]>,
    /// Each finalized height's slot and root, for the blocks this node saw
    /// finalize since it started; the latest [`BLOCKS_KEPT`].
    blocks: Mutex<std::collections::BTreeMap<u64, (u64, B32)>>,
    /// Rule version 14: each held fill's outcome, from the blocks this node
    /// executed since it started; the latest [`FILLS_KEPT`].
    fills: Mutex<FillsKept>,
    /// The most bytes of rows a list's page answers ([`PAGE_BYTES`]).
    page_bytes: std::sync::atomic::AtomicUsize,
    /// A frozen snapshot ([`Hub::freeze`]): the head is pinned to the
    /// finalized block, and readiness doesn't count the wall clock.
    frozen: std::sync::atomic::AtomicBool,
    /// `/v1/eth/prove`'s Ethereum source and settings ([`Hub::set_eth_prove`]).
    eth_prove: RwLock<Option<crate::eth_prove::ProveSource>>,
    /// `/v1/eth/prove`'s requests per client.
    pub prove_rate: crate::eth_prove::RateCounts,
    /// The proxies whose `X-Forwarded-For` names the client
    /// ([`Hub::set_trusted_proxies`]).
    trusted_proxies: RwLock<Vec<std::net::IpAddr>>,
    /// How a read reaches the driver's thread for blocks' bytes
    /// ([`Hub::set_ask`]): a transaction list's bodies ([`txs`]).
    ask: RwLock<Option<crate::AskFn>>,
    /// The asks pushed to the driver's thread whose query hasn't run or
    /// been dropped yet: at most [`ASKS_WAITING`] ([`Hub::ask`]).
    asks_waiting: Arc<std::sync::atomic::AtomicUsize>,
    /// How long a read waits for the driver's answer, in ms:
    /// [`crate::ASK_WAIT`] but in tests.
    ask_wait_ms: AtomicU64,
    /// The TXS items of the blocks the lists read last, so a page asked
    /// again, or the next one in the same blocks, reads no block.
    pub(crate) items: crate::explorer::BlockItems,
}

/// The most bytes of rows one page of a list answers (the feed's records
/// included): a list stops short of its `limit` there, with the cursor
/// after the last row it gives, so no answer passes [`Config`]'s 8 MiB
/// limit. The identity lead's ask of 22 Nov: the first membership page
/// after the import passed it.
pub const PAGE_BYTES: usize = 4 << 20;

/// The most asks of the driver's thread a hub has waiting at once
/// ([`Hub::ask`]): past it a page lists its rows without the bodies it
/// would ask for, as when the driver doesn't answer in time.
pub const ASKS_WAITING: usize = 4;

/// One of the [`ASKS_WAITING`] places, held by an ask's query until it
/// has run or been dropped.
struct AskPlace(Arc<std::sync::atomic::AtomicUsize>);

impl AskPlace {
    /// A free place, `None` when every one is held.
    fn take(waiting: &Arc<std::sync::atomic::AtomicUsize>) -> Option<AskPlace> {
        let free = waiting.fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| (n < ASKS_WAITING).then_some(n + 1));
        free.ok().map(|_| AskPlace(Arc::clone(waiting)))
    }
}

impl Drop for AskPlace {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A TDH day's token rows as this node derived the day, under the day's
/// `tokenRoot` and `tokenCount` (`OwnDays::tokens`): `(day, root, count)`.
pub type TokensFn = Arc<dyn Fn(u32, &B32, u32) -> Option<Vec<TokenRow>> + Send + Sync>;

/// Locally calculated details by day, wallet root and token root.
pub type DetailsFn = Arc<dyn Fn(u32, &B32, &B32) -> Option<Arc<Details>> + Send + Sync>;

/// An immutable index captured at the finalized application of a TDH day.
pub type ProfilesFn = Arc<dyn Fn(u32) -> Option<Arc<Snapshot>> + Send + Sync>;

/// The identities file's entries by principal id ([`Hub::set_plan`]).
pub type Imported = std::collections::HashMap<B32, chain_tx::identities::IdentityEntry>;

/// One day's token rows read: `(day, tokenRoot, rows)`.
type TokensHeld = (u32, B32, Arc<Vec<TokenRow>>);

/// Finalized heights whose slot the hub keeps: about four weeks at
/// 12-second slots.
pub const BLOCKS_KEPT: usize = 200_000;

/// Held fills whose outcome the hub keeps ([`Hub::add_fills`]), the latest.
pub const FILLS_KEPT: usize = 100_000;

/// Each held fill's outcome at its block's clearing step, by its txId: one
/// for each block this node executed that holds it (a fork's too), with
/// that block's root and height; and the txIds in the order they came, to
/// drop the oldest past [`FILLS_KEPT`].
#[derive(Debug, Default)]
struct FillsKept {
    by_tx: std::collections::HashMap<B32, Vec<(B32, u64, chain_exec::handlers::market::FillOutcome)>>,
    order: std::collections::VecDeque<B32>,
}

/// Ready ([`Hub::readiness`]): a pass within this much wall time, and a
/// head at most [`READY_SLOTS`] slots behind the pass's slot (three
/// minutes at 12-second slots).
pub const READY_PASS: std::time::Duration = std::time::Duration::from_secs(30);
pub const READY_SLOTS: u64 = 15;

/// The LegacyId map and the IdentityImport record (its value bytes) it
/// was built under.
type LegacyHeld = (Option<Vec<u8>>, Arc<reads::LegacyIds>);

/// A state's payer index and the state's two roots, which name its
/// contents.
type PayersHeld = ((B32, B32), Arc<private_groups::Payers>);

/// How many states' payer indexes the hub holds: the head's and the
/// finalized one's, which reads alternate between.
pub const PAYERS_HELD: usize = 2;

/// Every identity by level, as one state gave it.
#[derive(Debug)]
pub struct Ranked {
    /// The height of the finalized state it was built from.
    pub height: u64,
    pub built: std::time::Instant,
    /// `(raw, level, principal id)`, highest raw first, then by principal id.
    pub rows: Vec<reads::RankRow>,
}

/// How long a ranking serves after finality moved past it.
pub const RANKING_FOR: std::time::Duration = std::time::Duration::from_secs(120);

/// TDH days whose token rows the hub keeps read ([`Hub::tokens`]): the
/// finalized state's current day and the one before.
pub const TDH_DAYS_KEPT: usize = 2;

/// The most TDH days whose lists the hub holds ([`Hub::add_tdh`]). It
/// holds only the days its held views' states read ([`Hub::prune_tdh`]):
/// each state's current day and the day before. That is two days, and
/// three from the day's turn until the last view whose finalized state
/// read the old day leaves (the finalized state's day and the one before,
/// and the head's next day).
pub const TDH_LISTS_KEPT: usize = 3;

/// The TDH days `state` reads, each under the root `state` names: the day
/// before its current day (an identity's TDH change), then its current
/// day. None before the first day, and no day before once `state` no
/// longer holds its TdhDay record.
pub(crate) fn tdh_days_read(state: &State) -> Vec<DayLists> {
    let Ok(Some(now)) = chain_exec::tdh::current_day(state) else { return Vec::new() };
    let before = now.day.checked_sub(1).and_then(|n| chain_exec::tdh::day_lists(state, n).ok().flatten());
    before.into_iter().chain([now]).collect()
}

/// The most days' lists of validators the hub holds
/// ([`Hub::add_roster_list`]), a bound beside [`Hub::prune_roster_lists`]:
/// a state holds about a week of Roster records (a fix drops those up to
/// `D - faultWindowDays - 2`), more only while a fault's raise runs, so the
/// held views' finalized and head states name about sixteen days at most,
/// during a long finality stall. Were they to name more, each pass would
/// copy the oldest day's list again and drop it again, and that day would
/// answer 503.
pub const ROSTER_LISTS_KEPT: usize = 32;

/// Views the hub keeps for pinned reads: one per head move, so about the
/// last 13 minutes at 12-second slots. Each holds two forks, whose cost is
/// the changes made since.
pub const RECENT_VIEWS: usize = 64;

/// The most blocks above the finalized one the head feed serves
/// ([`Views::above`]): the first this many on the head's branch. While
/// finality moves, the head runs two to three epochs of eight slots ahead of
/// it, about 16 to 23 blocks; past this many, finality has stalled.
pub const HEAD_BLOCKS: usize = 64;

/// Views a node's own hub ([`Hub::local`]) keeps: the latest, and the one
/// before while a read still holds it.
pub const LOCAL_VIEWS: usize = 2;

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Hub").finish_non_exhaustive()
    }
}

impl Hub {
    /// A hub whose feed lives under `dir`.
    ///
    /// # Errors
    ///
    /// The feed's folder or log can't be opened.
    pub fn open(dir: &std::path::Path) -> std::io::Result<Arc<Hub>> {
        Ok(Hub::with(feed::Feed::open(dir)?, RECENT_VIEWS))
    }

    /// A node's own hub, for its local API's identity routes
    /// (`/api/v1/chain/id/`, the holder's identity screen and `validator
    /// identity`) on a node that doesn't run API mode: no listener, no feed
    /// and no files, the latest views only ([`LOCAL_VIEWS`]). The read tap
    /// fills it as it fills API mode's; the routes are API mode's.
    pub fn local() -> Arc<Hub> {
        Hub::with(feed::Feed::off(), LOCAL_VIEWS)
    }

    fn with(feed: feed::Feed, keep: usize) -> Arc<Hub> {
        Arc::new(Hub {
            views: RwLock::new(std::collections::VecDeque::new()),
            tdh: RwLock::new(Vec::new()),
            rosters: RwLock::new(Vec::new()),
            feed,
            driver: RwLock::new(None),
            wallet_check: RwLock::new(None),
            counts: Counts::default(),
            legacy: Mutex::new(None),
            payers: Mutex::new(Vec::new()),
            ranked: RwLock::new(None),
            ranking: Mutex::new(()),
            last_pass: Mutex::new(None),
            details: RwLock::new(None),
            profiles: RwLock::new(None),
            tokens: RwLock::new(None),
            tokens_read: Mutex::new(Vec::new()),
            plan: OnceLock::new(),
            keep,
            waves: waves::Caches::default(),
            chain_tag: OnceLock::new(),
            blocks: Mutex::new(std::collections::BTreeMap::new()),
            fills: Mutex::new(FillsKept::default()),
            page_bytes: std::sync::atomic::AtomicUsize::new(PAGE_BYTES),
            frozen: std::sync::atomic::AtomicBool::new(false),
            eth_prove: RwLock::new(None),
            prove_rate: crate::eth_prove::RateCounts::default(),
            trusted_proxies: RwLock::new(Vec::new()),
            ask: RwLock::new(None),
            asks_waiting: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            ask_wait_ms: AtomicU64::new(u64::try_from(crate::ASK_WAIT.as_millis()).unwrap_or(u64::MAX)),
            items: crate::explorer::BlockItems::default(),
        })
    }

    /// The proxies in front of this listener (`[chain.api] trusted_proxies`):
    /// only a connection from one of them names its client in
    /// `X-Forwarded-For` ([`http::Request::client`]). None by default.
    pub fn set_trusted_proxies(&self, proxies: Vec<std::net::IpAddr>) {
        *self.trusted_proxies.write().unwrap_or_else(PoisonError::into_inner) = proxies;
    }

    /// [`Hub::set_trusted_proxies`]'s list.
    pub fn trusted_proxies(&self) -> Vec<std::net::IpAddr> {
        self.trusted_proxies.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Where `/v1/eth/prove` reads the node's Ethereum source and its
    /// settings when a request comes. Without it the route answers 503.
    pub fn set_eth_prove(&self, source: crate::eth_prove::ProveSource) {
        *self.eth_prove.write().unwrap_or_else(PoisonError::into_inner) = Some(source);
    }

    /// [`Hub::set_eth_prove`]'s source, when set.
    pub fn eth_prove_source(&self) -> Option<crate::eth_prove::ProveSource> {
        self.eth_prove.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// Makes this hub a frozen snapshot's, before its first views: a node
    /// that serves a copy of a data dir at a mark, peerless and read-only,
    /// for a recording (`validator run --api-frozen-snapshot`). Each views
    /// set has its head pinned to its finalized block, so head and
    /// finalized reads agree; readiness counts no driver pass and no lag
    /// against the wall clock, since a frozen chain never moves; and
    /// `/v1/status` says `frozen` with the snapshot's height, without the
    /// process's counters of requests and transactions. Never on a live
    /// node.
    pub fn freeze(&self) {
        self.frozen.store(true, Ordering::Relaxed);
    }

    /// Whether [`Hub::freeze`] made this hub a frozen snapshot's, its
    /// views set or not.
    pub(crate) fn is_frozen(&self) -> bool {
        self.frozen.load(Ordering::Relaxed)
    }

    /// The frozen snapshot's height, the finalized block its views hold:
    /// `None` for a live hub, or before its views.
    pub fn frozen(&self) -> Option<u64> {
        if !self.is_frozen() {
            return None;
        }
        self.views().map(|v| v.finalized.at.height)
    }

    /// The most bytes of rows a list's page answers.
    pub fn page_bytes(&self) -> usize {
        self.page_bytes.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Sets [`Hub::page_bytes`], at least 1 KiB: tests page small lists.
    pub fn set_page_bytes(&self, n: usize) {
        self.page_bytes.store(n.max(1_024), std::sync::atomic::Ordering::Relaxed);
    }

    /// The latest views; `None` before the first pass.
    pub fn views(&self) -> Option<Arc<Views>> {
        self.views.read().unwrap_or_else(PoisonError::into_inner).back().cloned()
    }

    pub fn set_views(&self, v: Views) {
        // A frozen snapshot's head is its finalized block.
        let v = if self.is_frozen() {
            let head =
                Side { state: v.finalized.state.fork(), at: v.finalized.at, binding: v.finalized.binding.clone() };
            Views { head, above: Vec::new(), ..v }
        } else {
            v
        };
        let mut all = self.views.write().unwrap_or_else(PoisonError::into_inner);
        all.push_back(Arc::new(v));
        while all.len() > self.keep.max(1) {
            all.pop_front();
        }
    }

    /// The newest views whose finalized block (else whose head) is at
    /// `height`, and whether it is the finalized one.
    pub fn views_at(&self, height: u64) -> Option<(Arc<Views>, bool)> {
        let all = self.views.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = all.iter().rev().find(|v| v.finalized.at.height == height) {
            return Some((v.clone(), true));
        }
        all.iter().rev().find(|v| v.head.at.height == height).map(|v| (v.clone(), false))
    }

    /// The finalized heights pinned reads can take now: (lowest, highest).
    pub fn pinnable(&self) -> Option<(u64, u64)> {
        let all = self.views.read().unwrap_or_else(PoisonError::into_inner);
        let lo = all.iter().map(|v| v.finalized.at.height).min()?;
        let hi = all.iter().map(|v| v.finalized.at.height).max()?;
        Some((lo, hi))
    }

    /// The copied lists of TDH day `day` under `wallet_root`.
    pub fn tdh(&self, day: u32, wallet_root: &B32) -> Option<Arc<TdhHeld>> {
        let held = self.tdh.read().unwrap_or_else(PoisonError::into_inner);
        held.iter().find(|t| t.day == day && t.roots.wallet_root == *wallet_root).cloned()
    }

    /// Whether the hub holds day `day`'s lists under `wallet_root`.
    pub fn holds_tdh(&self, day: u32, wallet_root: &B32) -> bool {
        self.tdh(day, wallet_root).is_some()
    }

    /// Holds `t` in place of any copy of its day under its root; past
    /// [`TDH_LISTS_KEPT`], the first copied goes.
    pub fn add_tdh(&self, t: TdhHeld) {
        let mut held = self.tdh.write().unwrap_or_else(PoisonError::into_inner);
        held.retain(|h| !(h.day == t.day && h.roots.wallet_root == t.roots.wallet_root));
        held.push(Arc::new(t));
        while held.len() > TDH_LISTS_KEPT {
            held.remove(0);
        }
    }

    /// Drops the copied lists no held views read: of each held view, its
    /// finalized and head states' days ([`tdh_days_read`]), by root. A read
    /// pinned to a held view keeps its days; with no views held, nothing
    /// goes.
    pub fn prune_tdh(&self) {
        let read: Vec<(u32, B32)> = {
            let all = self.views.read().unwrap_or_else(PoisonError::into_inner);
            if all.is_empty() {
                return;
            }
            let states = all.iter().flat_map(|v| [&v.finalized.state, &v.head.state]);
            states.flat_map(tdh_days_read).map(|d| (d.day, d.wallet_root)).collect()
        };
        let mut held = self.tdh.write().unwrap_or_else(PoisonError::into_inner);
        held.retain(|h| read.contains(&(h.day, h.roots.wallet_root)));
    }

    /// The copied list of validators of day `day` under `root`.
    pub fn roster_list(&self, day: u32, root: &B32) -> Option<Arc<validator_days::RosterHeld>> {
        let held = self.rosters.read().unwrap_or_else(PoisonError::into_inner);
        held.iter().find(|l| l.day == day && l.root == *root).cloned()
    }

    /// Holds `l` in place of any copy of its day under its root; past
    /// [`ROSTER_LISTS_KEPT`], the oldest day's goes.
    pub fn add_roster_list(&self, l: validator_days::RosterHeld) {
        let mut held = self.rosters.write().unwrap_or_else(PoisonError::into_inner);
        held.retain(|h| !(h.day == l.day && h.root == l.root));
        held.push(Arc::new(l));
        while held.len() > ROSTER_LISTS_KEPT {
            let Some(i) = held.iter().enumerate().min_by_key(|(_, h)| h.day).map(|(i, _)| i) else { break };
            held.remove(i);
        }
    }

    /// Drops the copied lists of validators no held views name: of each
    /// held view, its finalized and head states' Roster records, by day and
    /// root. A read pinned to a held view keeps its days. With no views
    /// held, or a state that can't be read, nothing goes.
    pub fn prune_roster_lists(&self) {
        let named: Vec<(u32, B32)> = {
            let all = self.views.read().unwrap_or_else(PoisonError::into_inner);
            if all.is_empty() {
                return;
            }
            let mut named = Vec::new();
            for s in all.iter().flat_map(|v| [&v.finalized.state, &v.head.state]) {
                let Ok(days) = validator_days::held_days(s) else { return };
                named.extend(days.into_iter().map(|(d, r)| (d, r.roster_root)));
            }
            named
        };
        let mut held = self.rosters.write().unwrap_or_else(PoisonError::into_inner);
        held.retain(|l| named.contains(&(l.day, l.root)));
    }

    pub fn set_driver(&self, d: Driver) {
        *self.driver.write().unwrap_or_else(PoisonError::into_inner) = Some(d);
    }

    pub fn driver(&self) -> Option<Driver> {
        self.driver.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// How a read asks the driver's thread for what only it reads, a
    /// block's bytes: the node pushes `chain_node::read::ports::command(q)`
    /// to the driver's API inbox, as the local API's explorer asks it.
    pub fn set_ask(&self, f: crate::AskFn) {
        *self.ask.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    /// `f`'s answer, run on the driver's thread over its [`Reading`]:
    /// `None` with no ask wired, while [`ASKS_WAITING`] asks wait already,
    /// when the inbox refuses it, or after [`crate::ASK_WAIT`]. Only block
    /// bodies come this way, a page's blocks in one ask: a transaction
    /// list's and `GET /v1/tx/{id}`'s row ([`txs`]); every other read is
    /// the views'.
    ///
    /// The driver's API inbox is shared with the pool's asks and a
    /// submit's relay, and an API-mode node's driver takes every queued
    /// command in a pass, so a public reader's pages hold few places in it.
    /// An ask holds its place until its query has run or been dropped, and
    /// one whose reader stopped waiting reads no block.
    ///
    /// [`Reading`]: chain_node::read::ports::Reading
    pub(crate) fn ask<T: Send + 'static>(
        &self,
        f: impl FnOnce(&chain_node::read::ports::Reading<'_>) -> T + Send + 'static,
    ) -> Option<T> {
        let ask = self.ask.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        let place = AskPlace::take(&self.asks_waiting)?;
        let gone = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let left = Arc::clone(&gone);
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let q: chain_node::read::ports::Query = Box::new(move |r| {
            let _place = place;
            if !left.load(Ordering::SeqCst) {
                let _ = tx.send(f(r));
            }
        });
        if !ask(q) {
            return None;
        }
        let answer = rx.recv_timeout(std::time::Duration::from_millis(self.ask_wait_ms.load(Ordering::Relaxed))).ok();
        if answer.is_none() {
            gone.store(true, Ordering::SeqCst);
        }
        answer
    }

    /// How long a read waits for the driver's answer ([`Hub::ask`]).
    #[cfg(test)]
    pub(crate) fn set_ask_wait(&self, wait: std::time::Duration) {
        self.ask_wait_ms.store(u64::try_from(wait.as_millis()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    /// The identities file this node's chain imports, copied from its plan
    /// once (later calls change nothing): each identity's entry by its
    /// principal id.
    pub fn set_plan(&self, plan: &chain_exec::import::ImportPlan) {
        if self.plan.get().is_some() {
            return;
        }
        let ids = &plan.file().identities;
        let _ = self.plan.set((0..ids.len()).map(|i| (plan.principal(i), ids[i].clone())).collect());
    }

    /// Principal `p`'s entry in the identities file the chain imports, when
    /// the import created it.
    pub fn imported(&self, p: &B32) -> Option<&chain_tx::identities::IdentityEntry> {
        self.plan.get()?.get(p)
    }

    /// Whether this node holds the identities file (a schedule that imports).
    /// Every entry of the identities file, by principal id, when this
    /// node's chain imports one.
    pub fn plan(&self) -> Option<&Imported> {
        self.plan.get()
    }
    pub fn has_plan(&self) -> bool {
        self.plan.get().is_some()
    }

    /// Where token rows come from: the node's own TDH days.
    pub fn set_tokens(&self, f: TokensFn) {
        *self.tokens.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    pub fn set_details(&self, f: DetailsFn) {
        *self.details.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    pub fn set_profiles(&self, f: ProfilesFn) {
        *self.profiles.write().unwrap_or_else(PoisonError::into_inner) = Some(f);
    }

    fn profiles(&self, day: u32) -> Option<Arc<Snapshot>> {
        let f = self.profiles.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        f(day)
    }

    fn details(&self, day: u32, wallet: &B32, token: &B32) -> Option<Arc<Details>> {
        let f = self.details.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        f(day, wallet, token).filter(|d| d.matches(wallet, token))
    }

    /// Day `day`'s token rows under `root` and `count`, read once and kept
    /// for the latest [`TDH_DAYS_KEPT`] days read; `None` when this node
    /// has none of that day (it didn't derive it, or not in API mode).
    pub fn tokens(&self, day: u32, root: &B32, count: u32) -> Option<Arc<Vec<TokenRow>>> {
        let mut read = self.tokens_read.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((_, _, rows)) = read.iter().find(|(d, r, _)| *d == day && r == root) {
            return Some(rows.clone());
        }
        let f = self.tokens.read().unwrap_or_else(PoisonError::into_inner).clone()?;
        let rows = Arc::new(f(day, root, count)?);
        read.push((day, *root, rows.clone()));
        while read.len() > TDH_DAYS_KEPT {
            read.remove(0);
        }
        Some(rows)
    }

    /// The read tap's record of a driver pass at slot `slot`.
    pub fn passed(&self, slot: u64) {
        *self.last_pass.lock().unwrap_or_else(PoisonError::into_inner) = Some((slot, std::time::Instant::now()));
    }

    /// Whether the node is ready to serve (its head's lag in slots), and
    /// why not: views held, the driver passing (one within
    /// [`READY_PASS`]), and the head at most [`READY_SLOTS`] behind the
    /// pass's slot (not catching up, not stalled).
    pub fn readiness(&self) -> Result<u64, &'static str> {
        let Some(v) = self.views() else { return Err("no chain state read yet") };
        // A frozen snapshot is ready once it holds its views: it never
        // moves, so neither the driver nor the wall clock counts.
        if self.is_frozen() {
            return Ok(0);
        }
        let Some((slot, at)) = *self.last_pass.lock().unwrap_or_else(PoisonError::into_inner) else {
            return Err("the chain's driver hasn't passed");
        };
        if at.elapsed() > READY_PASS {
            return Err("the chain's driver hasn't passed in 30 s");
        }
        let lag = slot.saturating_sub(v.head.at.slot);
        if lag > READY_SLOTS {
            return Err("the head is more than 15 slots behind: catching up, or the chain makes no blocks");
        }
        Ok(lag)
    }

    /// The chain's tag, once the read tap has read the anchor.
    pub fn chain_tag(&self) -> Option<[u8; 8]> {
        self.chain_tag.get().copied()
    }

    pub fn set_chain_tag(&self, tag: [u8; 8]) {
        let _ = self.chain_tag.set(tag);
    }

    /// The slot and root of the finalized block at `height`, if the hub
    /// saw it.
    pub fn block_at(&self, height: u64) -> Option<(u64, B32)> {
        self.blocks.lock().unwrap_or_else(PoisonError::into_inner).get(&height).copied()
    }

    /// Records a finalized block's height, slot and root.
    pub fn add_block(&self, height: u64, slot: u64, root: B32) {
        let mut b = self.blocks.lock().unwrap_or_else(PoisonError::into_inner);
        b.insert(height, (slot, root));
        while b.len() > BLOCKS_KEPT {
            b.pop_first();
        }
    }

    /// Records the held fills' outcomes of the block `root` at `height`, as
    /// its clearing step computed them (`chain_block::frame::Applied`'s
    /// `fills`), once per block.
    pub fn add_fills(&self, root: &B32, height: u64, fills: &[chain_exec::handlers::market::FillOutcome]) {
        if fills.is_empty() {
            return;
        }
        let mut k = self.fills.lock().unwrap_or_else(PoisonError::into_inner);
        for f in fills {
            let held = k.by_tx.entry(f.tx_id).or_default();
            if held.iter().any(|(r, _, _)| r == root) {
                continue;
            }
            held.push((*root, height, f.clone()));
            k.order.push_back(f.tx_id);
        }
        while k.order.len() > FILLS_KEPT {
            if let Some(t) = k.order.pop_front() {
                let empty = k.by_tx.get_mut(&t).is_some_and(|v| {
                    v.remove(0);
                    v.is_empty()
                });
                if empty {
                    k.by_tx.remove(&t);
                }
            }
        }
    }

    /// The outcome of the fill `tx_id` in the block `root`, if this node
    /// executed that block since it started.
    pub fn fill_outcome(&self, tx_id: &B32, root: &B32) -> Option<chain_exec::handlers::market::FillOutcome> {
        let k = self.fills.lock().unwrap_or_else(PoisonError::into_inner);
        k.by_tx.get(tx_id)?.iter().find(|(r, _, _)| r == root).map(|(_, _, f)| f.clone())
    }

    pub(crate) fn count(&self, c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }

    /// The LegacyId map of `s`: built again only when its IdentityImport
    /// record differs from the one the map was built under (the import's
    /// blocks write LegacyId; nothing else does under native membership).
    pub fn legacy_ids(&self, s: &State) -> Result<Arc<reads::LegacyIds>, reads::ApiError> {
        let import = chain_state::state::StateView::get(s, &chain_state::keys::identity_import())?;
        let mut held = self.legacy.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((k, m)) = held.as_ref() {
            if *k == import {
                return Ok(m.clone());
            }
        }
        let m = Arc::new(reads::legacy_ids(s)?);
        *held = Some((import, m.clone()));
        Ok(m)
    }

    /// The payer index of `s` ([`private_groups::Payers`]): the one held
    /// for its two roots, else built from its records; either becomes the
    /// newest held, and past [`PAYERS_HELD`] the oldest goes.
    pub fn payers(&self, s: &State) -> Result<Arc<private_groups::Payers>, reads::ApiError> {
        let roots = s.roots();
        let mut held = self.payers.lock().unwrap_or_else(PoisonError::into_inner);
        let p = match held.iter().position(|(r, _)| *r == roots) {
            Some(i) => held.remove(i).1,
            None => Arc::new(private_groups::Payers::of(s)?),
        };
        held.insert(0, (roots, p.clone()));
        held.truncate(PAYERS_HELD);
        Ok(p)
    }

    /// The identities by level from `c`, the finalized state's read: the
    /// ranking held while it is of `c`'s height or younger than
    /// [`RANKING_FOR`]; else built again, while other readers take the one
    /// held. `None` when `c` reads a TDH day whose lists aren't copied.
    pub fn ranked(&self, c: &reads::Ctx<'_>) -> Result<Option<Arc<Ranked>>, reads::ApiError> {
        let held = self.ranked.read().unwrap_or_else(PoisonError::into_inner).clone();
        let fresh = |r: &Ranked| r.height == c.at.height || r.built.elapsed() < RANKING_FOR;
        if held.as_deref().is_some_and(fresh) {
            return Ok(held);
        }
        let _guard = match self.ranking.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) if held.is_some() => return Ok(held),
            Err(std::sync::TryLockError::WouldBlock) => self.ranking.lock().unwrap_or_else(PoisonError::into_inner),
        };
        // Another reader may have built it while this one waited.
        if let Some(r) = self.ranked.read().unwrap_or_else(PoisonError::into_inner).clone() {
            if fresh(&r) {
                return Ok(Some(r));
            }
        }
        let Some(rows) = reads::ranking(c)? else { return Ok(held) };
        let r = Arc::new(Ranked { height: c.at.height, built: std::time::Instant::now(), rows });
        *self.ranked.write().unwrap_or_else(PoisonError::into_inner) = Some(r.clone());
        Ok(Some(r))
    }
}

/// The running listener: dropping it stops it.
pub use http::Server;

/// Starts API mode's listener on `cfg.listen` over `hub`.
///
/// # Errors
///
/// The address can't be bound.
pub fn start(cfg: &Config, hub: Arc<Hub>) -> std::io::Result<Server> {
    start_on(std::net::TcpListener::bind(cfg.listen)?, cfg, hub)
}

/// [`start`] on `listener`, bound already (a frozen snapshot binds its
/// port before its copy, so a port in use shows at once).
///
/// # Errors
///
/// The listener can't be served.
pub fn start_on(listener: std::net::TcpListener, cfg: &Config, hub: Arc<Hub>) -> std::io::Result<Server> {
    // Each transaction's writes in the feed's families, for the feed's
    // writers: kept by this process's block execution from now on.
    chain_block::frame::keep_tx_writes(feed::in_feed_key);
    let limits = http::Limits::of(cfg);
    let handler: http::Handler = Arc::new(move |req: &http::Request| routes::handle(&hub, req, &limits));
    http::Server::spawn(listener, handler, http::Limits::of(cfg))
}
