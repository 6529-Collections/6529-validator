//! The address book's shell (the peer-to-peer release, step 3, piece B):
//! the one [`address_book`] machine of a host that takes part in peer
//! exchange (a home's onion host, a rack, a devnet node; never a home's
//! session host), its two clocks, and its file.
//!
//! **The clocks.** The machine takes protocol time for its records' expiry
//! and a monotonic time for every wait, window and age it keeps itself
//! ([`address_book::Now`]). The monotonic time here, [`Mono`], never goes
//! back, across restarts too: at a start it takes the larger of the value
//! saved with the book and the system time, then runs on [`Instant`]. A
//! system clock stepped forward while the host is down makes it jump
//! forward once at the next start, which only ends waits early and draws
//! a sample afresh; nothing makes it go back.
//!
//! **The file**, `<data>/p2p/addrbook`: the book as JSON, about 100 KB,
//! with the version and the monotonic time it was saved at. Written to a
//! temporary file, synced, renamed, and on Unix the folder synced, at most
//! once a minute after a change ([`BookShell::save_if_due`]) and at stop. A
//! file that can't be read, or holds another version, starts an empty
//! book with a warning; its key is kept if it can be read.
//!
//! **What it learns.** Every record the exchange keeps
//! ([`BookShell::learned`]), but a record of one of the release's relays
//! (the host's bootstrap list less the holder's peers), unless the holder
//! added it: a home reaches the relays through the release list, never
//! through its book, so its Tried and its outbound peers are homes.
//!
//! **The driver** ([`drive`]), one task per host start: the holder's peers
//! and [`Event::Started`] first, then a tick every 2 minutes and, but on a
//! relay, an outbound check every 30 s and a rotation an hour. It carries
//! out the book's dials and steps their ends back in ([`outcome_of`]), and
//! closes the connection a feeler or a check opened once it reached,
//! never another of the peer's. It tells the book of the outbound peers
//! it dialed as they come and go. At a home it keeps one relay connection
//! ([`Links::look`]): drawn among the 3 relays dialed at the start, the
//! others let go once the first records are in, another drawn when it is
//! lost and again a day on, never more than 3 at once in the redial plan.
//! A relay let go is dialed by no one, the host's Kademlia included, until
//! one is drawn again ([`p2p::HostHandle::let_go`], 0.31.1).

use crate::sm::address_book::{
    self, Book, Cfg, Effect, Event, Fail, Link, Now, Outcome, Peer, Purpose, Rec, Via, VERSION,
};
use p2p::{ConnectionId, Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How often a changed book is saved, at most.
pub const SAVE_EVERY: Duration = Duration::from_secs(60);

/// The machine's name in the transition log.
const MACHINE: &str = "address_book";

/// The saved book's version: the form of the file, [`Book`] as saved,
/// apart from the machine's [`VERSION`] in the transition log and the
/// vectors. The machine's version 4 (keep-two: a home's racks, held by
/// [`Links`] and never saved) left the file as version 3 wrote it, so a
/// book saved before the update loads after it. Raise it only when what
/// is saved changes; a file of another version starts a new book.
pub const BOOK_FILE_VERSION: u32 = 3;

/// A monotonic time in seconds that never goes back, across restarts too.
#[derive(Clone, Copy, Debug)]
pub struct Mono {
    base: u64,
    at: Instant,
}

impl Mono {
    /// Starts at the larger of `saved` (the time saved with the book) and
    /// `system` (the system time, in seconds).
    pub fn start(saved: u64, system: u64) -> Self {
        Mono { base: saved.max(system), at: Instant::now() }
    }

    /// The time now.
    pub fn now(&self) -> u64 {
        self.base + self.at.elapsed().as_secs()
    }
}

/// The file's form.
#[derive(Serialize, Deserialize)]
struct OnDisk {
    version: u32,
    mono: u64,
    book: Book,
}

/// Only the key of a file that is otherwise unreadable.
#[derive(Deserialize)]
struct KeyOnly {
    book: KeyOf,
}

#[derive(Deserialize)]
struct KeyOf {
    key: [u8; 32],
}

struct Inner {
    book: Book,
    mono: Mono,
    /// Changed since the last save, and when that was.
    dirty: bool,
    saved: Instant,
}

/// A host's address book: the machine, stepped under one lock, its clocks
/// and its file.
pub struct BookShell {
    cfg: Cfg,
    path: PathBuf,
    inner: Mutex<Inner>,
    /// The release's relays this host dials: no record of them is learned
    /// ([`BookShell::learned`]).
    relays: Mutex<BTreeSet<PeerId>>,
    /// One save at a time: the driver's and the network's at its stop.
    saving: Mutex<()>,
}

impl BookShell {
    /// The book kept at `path` under `cfg`, at system time `system`
    /// (seconds). What can't be read starts afresh, with a warning.
    pub fn open(cfg: Cfg, path: PathBuf, system: u64) -> Self {
        node_api::sm::config_line(MACHINE, VERSION, &cfg);
        let (book, saved) = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<OnDisk>(&bytes) {
                Ok(d) if d.version == BOOK_FILE_VERSION && fits(&cfg, &d.book) => (d.book, d.mono),
                Ok(d) => {
                    tracing::warn!(
                        "{}: an address book of version {} or another size, so this validator starts a new one",
                        path.display(),
                        d.version
                    );
                    (Book::new(&cfg, d.book.key), d.mono)
                }
                Err(e) => {
                    let key = serde_json::from_slice::<KeyOnly>(&bytes).map(|k| k.book.key);
                    tracing::warn!("{}: {e}, so this validator starts a new address book", path.display());
                    (Book::new(&cfg, key.unwrap_or_else(|_| fresh_key())), 0)
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (Book::new(&cfg, fresh_key()), 0),
            Err(e) => {
                tracing::warn!("{}: {e}, so this validator starts a new address book", path.display());
                (Book::new(&cfg, fresh_key()), 0)
            }
        };
        let inner = Inner { book, mono: Mono::start(saved, system), dirty: true, saved: Instant::now() };
        BookShell { cfg, path, inner: Mutex::new(inner), relays: Mutex::default(), saving: Mutex::new(()) }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The machine's settings.
    pub fn cfg(&self) -> &Cfg {
        &self.cfg
    }

    /// The time now, at protocol time `protocol`.
    pub fn now(&self, protocol: u64) -> Now {
        Now { protocol, mono: self.lock().mono.now() }
    }

    /// The monotonic time now.
    pub fn mono(&self) -> u64 {
        self.lock().mono.now()
    }

    /// The release's relays this host dials, of which it learns no record.
    pub fn set_relays(&self, relays: BTreeSet<PeerId>) {
        *self.relays.lock().unwrap_or_else(|e| e.into_inner()) = relays;
    }

    /// A verified record the exchange kept, told by `source` via `via`, at
    /// protocol time `protocol`: stepped as learned, but a record of a
    /// release relay this host dials, unless the holder added it.
    pub fn learned(&self, record: Rec, source: Peer, via: Via, protocol: u64) {
        let relay = self.relays.lock().unwrap_or_else(|e| e.into_inner()).contains(&record.peer.0);
        if relay && !self.lock().book.is_added(&record.peer) {
            return;
        }
        self.step(Event::Learned { record, source, via }, protocol);
    }

    /// Steps the machine with `event` at protocol time `protocol`: its
    /// effects, for the network to carry out.
    pub fn step(&self, event: Event, protocol: u64) -> Vec<Effect> {
        let mut i = self.lock();
        let now = Now { protocol, mono: i.mono.now() };
        let before = std::mem::replace(&mut i.book, Book::new(&self.cfg, [0; 32]));
        let logged = tracing::enabled!(target: node_api::sm::TARGET, tracing::Level::DEBUG).then(|| before.clone());
        let (after, fx) = address_book::step(&self.cfg, before, event.clone(), now);
        if let Some(from) = logged {
            node_api::sm::transition(MACHINE, VERSION, protocol, &from, &event, &after, &fx);
        }
        i.book = after;
        i.dirty = true;
        fx
    }

    /// The records a `/peers` answer to `asker` holds from the book.
    pub fn answer(&self, asker: &Peer, kind: address_book::Asker, protocol: u64) -> Vec<Rec> {
        let i = self.lock();
        let now = Now { protocol, mono: i.mono.now() };
        address_book::answer_sample(&self.cfg, &i.book, asker, kind, now, &BTreeSet::new())
            .into_iter()
            .cloned()
            .collect()
    }

    /// Whether `peer` is one this host asks for records: an outbound peer
    /// or the kept relay.
    pub fn may_ask(&self, peer: &Peer) -> bool {
        address_book::may_ask(&self.lock().book, peer)
    }

    /// The book as it stands (tests and the status).
    pub fn snapshot(&self) -> Book {
        self.lock().book.clone()
    }

    /// Saves the book if it changed and [`SAVE_EVERY`] has passed since
    /// the last save.
    pub fn save_if_due(&self) {
        let due = {
            let i = self.lock();
            i.dirty && i.saved.elapsed() >= SAVE_EVERY
        };
        if due {
            self.save();
        }
    }

    /// Saves the book now (at stop); a failure is warned about.
    pub fn save(&self) {
        let _one = self.saving.lock().unwrap_or_else(|e| e.into_inner());
        let bytes = {
            let mut i = self.lock();
            let d = OnDisk { version: BOOK_FILE_VERSION, mono: i.mono.now(), book: i.book.clone() };
            i.dirty = false;
            i.saved = Instant::now();
            serde_json::to_vec(&d)
        };
        let written = bytes.map_err(|e| e.to_string()).and_then(|b| write_atomic(&self.path, &b));
        if let Err(e) = written {
            tracing::warn!("{}: {e}: the address book was not saved", self.path.display());
            self.lock().dirty = true;
        }
    }
}

// ------------------------------------------------------------ the driver

/// Where a record's address is dialed: the address itself, but in tests,
/// which map onion addresses onto `/memory`.
pub type AddrOf = Arc<dyn Fn(&str) -> Option<Multiaddr> + Send + Sync>;

/// The [`AddrOf`] of a running node: the address itself.
pub fn addr_itself() -> AddrOf {
    Arc::new(|a: &str| a.parse().ok())
}

/// A release relay put into the redial plan, or taken out of it.
pub type RelayFn = Arc<dyn Fn(PeerId) + Send + Sync>;

/// The most release relays a home's redial plan holds at once.
pub const PLAN_RELAYS: usize = 3;
/// The release racks a home keeps, two different ones (the coordinator,
/// 11 November): a block that stalls at one comes from the other.
pub const KEPT_RACKS: usize = 2;
/// A rack kept lost, or one that answered Full or Refused, while Tor
/// carries: one more is drawn for its place at once, but not within this
/// of the last draw (monotonic seconds).
pub const DRAW_AT_MOST_EVERY: u64 = 60;
/// The most draws an hour in place of racks that answered Full or Refused,
/// all places together.
pub const FULL_DRAWS_AN_HOUR: usize = 6;
/// A draw leaves out the relays lost, or drawn and never up, within this
/// (monotonic seconds), while any other is left to draw.
pub const LEFT_OUT_FOR: u64 = 3600;
/// While the chain runs, the relay kept that hasn't subscribed to
/// chain-block this long after its chain gossip stream opened (seconds)
/// counts as lost ([`Links::rack_rule`]).
pub const RACK_WITHIN: u64 = 30;
/// A rack asked to keep this home that hasn't answered this long after the
/// ask is taken to have answered [`KeepAnswer::Refused`] ([`ask_keep`]):
/// its place is redrawn, and the draw counts toward
/// [`FULL_DRAWS_AN_HOUR`], so a rack that never answers can't leave its
/// place asking for ever.
pub const KEEP_ASK_WITHIN: Duration = Duration::from_secs(30);
/// How often the driver looks at its relay connection with no other cause
/// (the waits above end on time, not on a change).
const LOOK_EVERY: Duration = Duration::from_secs(5);

/// The chain node's view of this host's peers, for the rack rules: a seam
/// until H6's `chain_role_of` is on this branch.
pub trait ChainRoles: Send + Sync {
    /// Whether the chain runs on this host now.
    fn running(&self) -> bool;
    /// Whether `peer` is a rack: it subscribed to chain-block.
    fn is_rack(&self, peer: &PeerId) -> bool;
    /// When `peer`'s chain gossip stream opened, in the book's monotonic
    /// seconds, if it has.
    fn opened(&self, peer: &PeerId) -> Option<u64>;
}

/// A rack's answer to a home that asks to be kept (H8's `keep_rack`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeepAnswer {
    /// Kept: the rack delivers to this home first.
    Kept,
    /// The rack keeps as many homes as it takes.
    Full,
    /// Refused for another reason, or no answer within [`KEEP_ASK_WITHIN`]
    /// ([`ask_keep`]).
    Refused,
    /// An older rack with no such ask: kept by this home alone, announce
    /// and fetch over it as before.
    Unsupported,
}

/// The chain node's delivery side, for the racks kept: a seam until H8's
/// `keep_rack` and `set_kept_racks` are on this branch.
pub trait KeepRacks: Send + Sync {
    /// Asks `rack` to keep this home. The future need not end: the driver
    /// waits [`KEEP_ASK_WITHIN`] for it and then takes the answer as
    /// [`KeepAnswer::Refused`] ([`ask_keep`]). An answer after that is
    /// dropped.
    fn keep_rack(&self, rack: PeerId) -> futures::future::BoxFuture<'static, KeepAnswer>;
    /// The racks kept now, after every change.
    fn set_kept_racks(&self, racks: BTreeSet<PeerId>);
}

/// No delivery side here: every rack answers [`KeepAnswer::Unsupported`],
/// so each rack drawn is kept by this home alone.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeep;

impl KeepRacks for NoKeep {
    fn keep_rack(&self, _: PeerId) -> futures::future::BoxFuture<'static, KeepAnswer> {
        Box::pin(async { KeepAnswer::Unsupported })
    }
    fn set_kept_racks(&self, _: BTreeSet<PeerId>) {}
}

/// `rack` asked through `keep` to keep this home: its answer, or
/// [`KeepAnswer::Refused`] if none comes within `within`
/// ([`KEEP_ASK_WITHIN`] in the driver).
pub fn ask_keep(
    keep: &dyn KeepRacks,
    rack: PeerId,
    within: Duration,
) -> futures::future::BoxFuture<'static, KeepAnswer> {
    let ask = keep.keep_rack(rack);
    Box::pin(async move { tokio::time::timeout(within, ask).await.unwrap_or(KeepAnswer::Refused) })
}

/// No chain on this host: the rack rules never arm and nothing is logged.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoChain;

impl ChainRoles for NoChain {
    fn running(&self) -> bool {
        false
    }
    fn is_rack(&self, _: &PeerId) -> bool {
        false
    }
    fn opened(&self, _: &PeerId) -> Option<u64> {
        None
    }
}

/// A rack a home keeps, for the chain node's field check: which, since
/// when, and in which place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeptRack {
    /// The rack.
    pub peer: PeerId,
    /// When it was kept, in unix seconds.
    pub kept_at_unix: u64,
    /// Its place, 0 or 1: a rack drawn in place of another takes its
    /// place, so a replacement shows as the same slot with another peer.
    pub slot: u8,
}

/// The racks a home keeps, by slot, at most two; none elsewhere
/// ([`crate::network::P2pNetwork::kept_racks`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KeptRacks {
    /// The racks kept.
    pub racks: Vec<KeptRack>,
}

/// The racks kept as [`Links::kept_now`] gives them: slot, peer, and when
/// kept in monotonic seconds.
pub type KeptNow = Vec<(u8, PeerId, u64)>;

/// The racks kept as last published: a change once, never at each look.
#[derive(Clone, Debug, Default)]
pub struct KeptWatch {
    last: KeptNow,
}

impl KeptWatch {
    /// The racks kept now: the new set if it changed since the last call
    /// (a keep, a loss, a redraw, a replacement), else nothing.
    pub fn changed(&mut self, now: KeptNow) -> Option<KeptNow> {
        (now != self.last).then(|| {
            self.last = now.clone();
            now
        })
    }
}

/// `kept` as [`KeptRacks`], their times in unix seconds: the book's
/// monotonic time is `mono` at unix time `unix`.
pub fn kept_racks_at(kept: &[(u8, PeerId, u64)], mono: u64, unix: u64) -> KeptRacks {
    KeptRacks {
        racks: kept
            .iter()
            .map(|(slot, peer, at)| KeptRack {
                peer: *peer,
                kept_at_unix: unix.saturating_sub(mono.saturating_sub(*at)),
                slot: *slot,
            })
            .collect(),
    }
}

/// A change in the racks connected while the chain runs, to log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RackChange {
    /// None connected (at the first look, or after some were).
    NoneConnected,
    /// `racks` connected again, `after_s` seconds with none.
    Back {
        /// Racks connected now.
        racks: usize,
        /// Seconds with none.
        after_s: u64,
    },
}

/// The racks connected, seen at each look while the chain runs: a change
/// once, never at each look.
#[derive(Clone, Copy, Debug, Default)]
pub struct RackCount {
    last: Option<usize>,
    none_since: u64,
}

impl RackCount {
    /// `racks` connected at `mono`, the chain running or not: the change to
    /// log, if any. With the chain off nothing is logged, and the next look
    /// with it on starts again.
    pub fn see(&mut self, running: bool, racks: usize, mono: u64) -> Option<RackChange> {
        if !running {
            self.last = None;
            return None;
        }
        match (self.last.replace(racks), racks) {
            (Some(0), 0) => None,
            (_, 0) => {
                self.none_since = mono;
                Some(RackChange::NoneConnected)
            }
            (Some(0), n) => Some(RackChange::Back { racks: n, after_s: mono.saturating_sub(self.none_since) }),
            _ => None,
        }
    }
}

/// A home's relay connection's times, in monotonic seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keeping {
    /// After the start, two of the start's relays up are drawn at random
    /// and asked to keep the home, one for each place, and the others are
    /// let go (10 minutes); none is asked before. With one up then, one
    /// more is drawn for the other place at once.
    pub first: u64,
    /// A place with no rack this long, while Tor carries and no free relay
    /// of the plan is up, draws one more (5 minutes); a drawn rack that
    /// doesn't come up in it is let go. A place whose rack is lost draws at
    /// once instead ([`DRAW_AT_MOST_EVERY`]).
    pub lost: u64,
    /// A place's rack is drawn again this long after it was kept (a day),
    /// one place at a time.
    pub every: u64,
}

impl Default for Keeping {
    fn default() -> Self {
        Keeping { first: 600, lost: 300, every: address_book::DAY }
    }
}

/// What drives a host's book ([`drive`]).
#[derive(Clone)]
pub struct Drive {
    /// The peers the holder added (`p2p.bootstrap`), at their addresses.
    pub holder: Vec<(PeerId, String)>,
    /// The release's relays this host knows: its bootstrap list less the
    /// holder's peers. No record of them is learned.
    pub relays: Vec<PeerId>,
    /// At a home's onion host, the relays dialed at the start: a relay
    /// connection is kept ([`Links::look`]). `None` elsewhere: the bootstrap
    /// list stays the redial plan's.
    pub start_relays: Option<Vec<PeerId>>,
    /// Puts a relay into the redial plan, and takes one out.
    pub relay_add: RelayFn,
    /// Takes a relay out of the redial plan; the driver closes it.
    pub relay_release: RelayFn,
    /// Whether the book picks outbound peers: never on a relay, whose book
    /// makes only feelers and checks.
    pub outbound: bool,
    /// How often a tick comes ([`address_book::TICK_EVERY`] seconds).
    pub tick: Duration,
    /// How often one outbound peer is rotated out (an hour).
    pub rotate: Duration,
    /// How often the book is asked for another outbound peer (30 s).
    pub need: Duration,
    /// The relay connection's times.
    pub keeping: Keeping,
    /// Where a record's address is dialed.
    pub addr_of: AddrOf,
    /// Whether Arti is ready now: a dial that fails while it isn't is
    /// stepped as `TorNotReady`. Always without Tor.
    pub tor_ready: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Whether Tor carries now (ready, and proven since its way began):
    /// only then are more relays drawn. Always without Tor.
    pub tor_carries: Arc<dyn Fn() -> bool + Send + Sync>,
    /// The chain node's view of the peers, for the rack rules.
    pub chain: Arc<dyn ChainRoles>,
    /// The chain node's delivery side: the racks asked to keep this home,
    /// and told which are kept.
    pub keep: Arc<dyn KeepRacks>,
    /// The racks kept, published at every change ([`KeptRacks`]).
    pub kept_racks: Arc<tokio::sync::watch::Sender<KeptRacks>>,
}

/// How a dial the book asked for ended, as the host told it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialEnd {
    /// Not dialed: an outbound pick or a check of a peer connected
    /// already.
    Up,
    /// The host's outcome, and whether Arti was ready then.
    Ended {
        /// How it ended.
        outcome: p2p::sm::peer_table::Outcome,
        /// Arti was ready when it ended.
        tor_ready: bool,
    },
    /// The host would not dial the address (its mode or its routes).
    Refused,
    /// No end: the host stopped first.
    Gone,
}

/// The book's outcome of a dial's end, `None` when there is nothing to
/// tell. Reached once its connection identified, or when a peer up
/// already wasn't dialed. A failure on this host's side (its own limits,
/// or any failure while Arti isn't ready) is stepped as `TorNotReady`, the
/// one failure the machine never counts against the peer. A missing
/// descriptor is `OnionNotFound`, and the rest `Other`.
pub fn outcome_of(end: DialEnd) -> Option<Outcome> {
    use p2p::sm::peer_table::{FailKind, Outcome as Ended};
    Some(match end {
        DialEnd::Gone => return None,
        DialEnd::Up | DialEnd::Ended { outcome: Ended::Identified, .. } => Outcome::Reached,
        DialEnd::Refused => Outcome::Failed(Fail::Other),
        DialEnd::Ended { outcome: Ended::Failed(FailKind::Denied), .. } | DialEnd::Ended { tor_ready: false, .. } => {
            Outcome::Failed(Fail::TorNotReady)
        }
        DialEnd::Ended { outcome: Ended::Failed(FailKind::NotFound), .. } => Outcome::Failed(Fail::OnionNotFound),
        DialEnd::Ended { .. } => Outcome::Failed(Fail::Other),
    })
}

/// Whether the book's dial for `purpose` of a peer `up` or not goes out:
/// always for a feeler, whose dial alone proves the record's address;
/// otherwise only to a peer not up. A check of a peer up counts as reached.
pub fn dials(purpose: Purpose, up: bool) -> bool {
    !up || purpose == Purpose::Feeler
}

/// What the driver does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Act {
    /// Dial `peer` at `addr`, for `purpose`.
    Dial {
        /// Whom.
        peer: Peer,
        /// Where.
        addr: String,
        /// What for.
        purpose: Purpose,
    },
    /// Close this one connection, which the book's dial opened.
    Close(ConnectionId),
    /// Put this release relay into the redial plan.
    AddRelay(PeerId),
    /// Take this release relay out of the redial plan and close it.
    ReleaseRelay(PeerId),
    /// Ask this rack to keep this home ([`KeepRacks::keep_rack`]), this
    /// ask numbered; its answer, or its time running out, goes to
    /// [`Links::answered_ask`] with the number, so an answer to an older
    /// ask of the same rack changes nothing.
    AskKeep(PeerId, u64),
    /// The racks kept changed: these now ([`KeepRacks::set_kept_racks`]).
    KeptRacks(BTreeSet<PeerId>),
}

/// One of the places of the racks a home keeps.
#[derive(Clone, Debug, Default)]
struct Place {
    /// The rack kept here (it answered Kept, or Unsupported), and when it
    /// answered: the daily draw comes a day after that.
    kept: Option<(PeerId, u64)>,
    /// A rack asked to keep this home, waiting for its answer, and the
    /// ask's number.
    asking: Option<(PeerId, u64)>,
    /// A rack drawn for this place, waiting to come up, and since when.
    drawn: Option<(PeerId, u64)>,
    /// A rack that answered Full or Refused here, its connection held for
    /// announce and fetch until another answers Kept.
    held: Option<PeerId>,
    /// When this place's next draw is due: after a loss, a rack let go by
    /// the rack rule, a drawn rack never up, or a Full or Refused answer.
    draw_at: Option<u64>,
    /// The next draw replaces a rack that answered Full or Refused: it
    /// counts toward [`FULL_DRAWS_AN_HOUR`].
    after_full: bool,
    /// Since when this place has had no rack (or Tor last didn't carry).
    empty_since: u64,
}

impl Place {
    /// No rack kept, asked or drawn here.
    fn empty(&self) -> bool {
        self.kept.is_none() && self.asking.is_none() && self.drawn.is_none()
    }

    /// The racks this place holds in the redial plan.
    fn holds(&self, r: &PeerId) -> bool {
        self.kept.is_some_and(|(k, _)| k == *r)
            || self.asking.is_some_and(|(a, _)| a == *r)
            || self.drawn.is_some_and(|(d, _)| d == *r)
            || self.held == Some(*r)
    }
}

/// The racks a home keeps (design 4.3 and 4.5).
#[derive(Clone, Debug)]
struct Keep {
    /// The release's relays.
    relays: Vec<PeerId>,
    /// The start's relays.
    start: Vec<PeerId>,
    /// Those in the redial plan, and since when (monotonic), oldest first:
    /// at most [`PLAN_RELAYS`].
    plan: Vec<(PeerId, u64)>,
    /// The places, [`KEPT_RACKS`] of them.
    places: [Place; KEPT_RACKS],
    /// When the driver started; whether the start's draw is done.
    started: u64,
    first_done: bool,
    /// When the last draw was.
    last_draw: Option<u64>,
    /// When each draw in place of a Full or Refused answer was, within
    /// the hour.
    full_draws: Vec<u64>,
    /// Relays lost, drawn and never up, or answering Full or Refused, and
    /// when: left out of draws for [`LEFT_OUT_FOR`].
    left_out: Vec<(PeerId, u64)>,
    /// Relays the rack rule let go, and when.
    no_rack: Vec<(PeerId, u64)>,
    /// The rack the book holds as its relay link.
    book_link: Option<PeerId>,
    /// The racks kept as last reported.
    reported: BTreeSet<PeerId>,
    /// The next ask's number.
    next_ask: u64,
    times: Keeping,
}

/// The shell's side of the book: what it tells the book of the host's
/// connections, and what it does with the book's effects. Pure, so each
/// rule is tested apart from a host.
#[derive(Clone, Debug, Default)]
pub struct Links {
    /// The book's outbound peers connected, each with the connection its
    /// dial opened (`None` for one up already, which it never closes).
    ours: BTreeMap<PeerId, Option<ConnectionId>>,
    /// At a home: the racks kept.
    home: Option<Keep>,
}

/// `n` of `relays` drawn at random by `rand`, in the draw's order.
pub fn start_relays(relays: &[PeerId], rand: u64, n: usize) -> Vec<PeerId> {
    let mut pool = relays.to_vec();
    let mut r = rand;
    let mut out = Vec::new();
    while out.len() < n && !pool.is_empty() {
        r = r.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        out.push(pool.swap_remove(((r >> 33) % pool.len() as u64) as usize));
    }
    out
}

impl Links {
    /// A home's: the release's `relays`, of which `start` are in the redial
    /// plan from the start, at monotonic time `mono`.
    pub fn home(relays: &[PeerId], start: &[PeerId], mono: u64, times: Keeping) -> Self {
        let place = Place { empty_since: mono, ..Place::default() };
        let keep = Keep {
            relays: relays.to_vec(),
            start: start.to_vec(),
            plan: start.iter().map(|r| (*r, mono)).collect(),
            places: [place.clone(), place],
            started: mono,
            first_done: false,
            last_draw: None,
            full_draws: Vec::new(),
            left_out: Vec::new(),
            no_rack: Vec::new(),
            book_link: None,
            reported: BTreeSet::new(),
            next_ask: 0,
            times,
        };
        Links { ours: BTreeMap::new(), home: Some(keep) }
    }

    /// The relays in the redial plan now (a home's).
    pub fn plan(&self) -> Vec<PeerId> {
        self.home.as_ref().map_or_else(Vec::new, |k| k.plan.iter().map(|(r, _)| *r).collect())
    }

    /// The racks kept, by slot (a home's): slot, peer, and when it was kept
    /// in monotonic seconds. A rack drawn in place of another takes its
    /// slot.
    pub fn kept_now(&self) -> KeptNow {
        self.home.as_ref().map_or_else(Vec::new, |k| {
            k.places.iter().enumerate().filter_map(|(i, p)| p.kept.map(|(r, at)| (i as u8, r, at))).collect()
        })
    }

    /// The racks kept (a home's): each answered Kept, or Unsupported.
    pub fn kept_racks(&self) -> BTreeSet<PeerId> {
        self.home.as_ref().map_or_else(BTreeSet::new, Keep::kept)
    }

    /// What to do for the book's effect `f`. A closed outbound peer is
    /// forgotten; only a connection the book's dial opened is closed.
    pub fn effect(&mut self, f: Effect) -> Option<Act> {
        match f {
            Effect::Dial { peer, addr, purpose, .. } => Some(Act::Dial { peer, addr, purpose }),
            Effect::Close(p) => self.ours.remove(&p.0).flatten().map(Act::Close),
        }
    }

    /// What the book hears of a dial's end, and the connection to close:
    /// a feeler's or a check's own, once it reached. An outbound pick that
    /// reached is connected for the book, its connection kept.
    pub fn dialed(
        &mut self,
        peer: Peer,
        addr: String,
        purpose: Purpose,
        end: DialEnd,
        conn: Option<ConnectionId>,
    ) -> (Vec<Event>, Option<ConnectionId>) {
        let Some(outcome) = outcome_of(end) else { return (Vec::new(), None) };
        let mut events = vec![Event::Dialed { peer, addr, outcome, purpose }];
        let mut close = None;
        if outcome == Outcome::Reached {
            if purpose == Purpose::Outbound {
                self.ours.insert(peer.0, conn);
                events.push(Event::Connected { peer, link: Link::Mesh });
            } else {
                close = conn;
            }
        }
        (events, close)
    }

    /// What the book hears and the driver does when the host's connected
    /// peers are `up`, at monotonic time `mono`, Tor carrying or not
    /// (`carries`), `rand` for the draws:
    /// - an outbound peer that left is disconnected for the book;
    /// - at a home, [`Keeping::first`] after the start, a rack is asked to
    ///   keep it for each place, drawn at random among the start's relays
    ///   up, two different ones, and the start's others are let go; none
    ///   before; with none up then, the first up after;
    /// - a rack kept or asked that left, or a rack drawn and not up within
    ///   [`Keeping::lost`], frees its place: one more is drawn for it at
    ///   once while Tor carries (none while it doesn't: then once it does);
    /// - a rack drawn for a place that comes up is asked to keep this home;
    /// - [`Keeping::every`] after a place's rack was kept, one more is
    ///   drawn for it, one place at a time; asked once up, and kept in its
    ///   place once it answers Kept, the old one let go;
    /// - with a place empty and no relay of the plan up for
    ///   [`Keeping::lost`] while Tor carries, one more is drawn for it;
    /// - draws: at most one in [`DRAW_AT_MOST_EVERY`], never a relay in the
    ///   plan (so never the other place's rack), leaving out the relays
    ///   lost, never up or answering Full or Refused within
    ///   [`LEFT_OUT_FOR`] while any other is left; a full plan lets its
    ///   oldest relay no place holds go first, and with none such, no draw.
    pub fn look(&mut self, up: &BTreeSet<PeerId>, rand: u64, mono: u64, carries: bool) -> (Vec<Event>, Vec<Act>) {
        let mut events = Vec::new();
        let mut acts = Vec::new();
        let gone: Vec<PeerId> = self.ours.keys().filter(|p| !up.contains(p)).copied().collect();
        for p in gone {
            self.ours.remove(&p);
            events.push(Event::Disconnected { peer: Peer(p) });
        }
        let Some(k) = self.home.as_mut() else { return (events, acts) };
        k.left_out.retain(|(_, at)| mono < at + LEFT_OUT_FOR);
        k.full_draws.retain(|at| mono < at + LEFT_OUT_FOR);
        for i in 0..KEPT_RACKS {
            k.losses(i, up, mono, &mut acts);
        }
        // The start's draw, ten minutes on: a rack for each place among the
        // start's relays up.
        if !k.first_done && mono >= k.started + k.times.first {
            for i in 0..KEPT_RACKS {
                k.ask_one_up(i, up, rand.wrapping_add(i as u64), &mut acts);
            }
            if k.places.iter().any(|p| !p.empty()) {
                k.first_done = true;
                let others: Vec<PeerId> =
                    k.plan.iter().map(|(r, _)| *r).filter(|r| !k.places.iter().any(|p| p.holds(r))).collect();
                for r in others {
                    // Never up by the start's draw: left out of the next.
                    if !up.contains(&r) {
                        k.left_out.push((r, mono));
                    }
                    k.release(r, &mut acts);
                }
                for p in k.places.iter_mut().filter(|p| p.empty()) {
                    p.draw_at = Some(mono);
                }
            }
        } else if k.first_done {
            for i in 0..KEPT_RACKS {
                if k.places[i].empty() {
                    k.ask_one_up(i, up, rand.wrapping_add(i as u64), &mut acts);
                }
            }
        }
        if !carries {
            for p in k.places.iter_mut().filter(|p| p.empty()) {
                p.empty_since = mono;
            }
        } else {
            for i in 0..KEPT_RACKS {
                k.draws(i, up, rand.wrapping_add(7 * i as u64), mono, &mut acts);
            }
        }
        k.report(&mut events, &mut acts);
        (events, acts)
    }

    /// `rack`'s answer to this home's ask to be kept, at `mono`:
    /// - Kept or Unsupported: kept in its place; the place's old rack (the
    ///   one the daily draw replaces, or one that answered Full or Refused)
    ///   let go, and with it every relay of the plan no place holds (a rack
    ///   lost and redialed), each unless the plan holds it for another
    ///   place or as a start relay before the start's draw;
    /// - Full or Refused (no answer within [`KEEP_ASK_WITHIN`] reads as
    ///   Refused): not kept, and left out of draws for the hour.
    ///   Its connection is held for announce and fetch until another rack
    ///   answers Kept here (the first such only; a later one is let go),
    ///   and one more is drawn for the place: at most one draw in
    ///   [`DRAW_AT_MOST_EVERY`] and [`FULL_DRAWS_AN_HOUR`] such draws an
    ///   hour, never the other place's rack.
    pub fn answered(&mut self, rack: PeerId, answer: KeepAnswer, mono: u64) -> (Vec<Event>, Vec<Act>) {
        let ask = self.home.as_ref().and_then(|k| k.places.iter().find_map(|p| p.asking.filter(|(r, _)| *r == rack)));
        match ask {
            Some((_, n)) => self.answered_ask(rack, n, answer, mono),
            None => (Vec::new(), Vec::new()),
        }
    }

    /// [`Links::answered`] for ask number `ask` of `rack`, as the driver
    /// gives it: an answer, or the time running out, of an older ask of
    /// the same rack (one left by a loss, then asked again) changes
    /// nothing and is not reported.
    pub fn answered_ask(&mut self, rack: PeerId, ask: u64, answer: KeepAnswer, mono: u64) -> (Vec<Event>, Vec<Act>) {
        let (mut events, mut acts) = (Vec::new(), Vec::new());
        let Some(k) = self.home.as_mut() else { return (events, acts) };
        let Some(i) = k.places.iter().position(|p| p.asking == Some((rack, ask))) else { return (events, acts) };
        k.places[i].asking = None;
        match answer {
            KeepAnswer::Kept | KeepAnswer::Unsupported => {
                let place = &mut k.places[i];
                let old = place.kept.replace((rack, mono)).map(|(r, _)| r);
                let held = place.held.take();
                place.draw_at = None;
                place.after_full = false;
                for r in old.into_iter().chain(held) {
                    k.let_go(r, &mut acts);
                }
                // And every other relay of the plan no place holds: a rack
                // lost and redialed (a third connection once it is back),
                // but a start relay before the start's draw.
                k.let_go_unheld(&mut acts);
            }
            KeepAnswer::Full | KeepAnswer::Refused => {
                k.left_out.push((rack, mono));
                let place = &mut k.places[i];
                if place.held.is_none() && place.kept.is_none() {
                    place.held = Some(rack);
                } else {
                    k.let_go(rack, &mut acts);
                }
                let place = &mut k.places[i];
                place.draw_at = Some(mono);
                place.after_full = true;
            }
        }
        k.report(&mut events, &mut acts);
        (events, acts)
    }

    /// The rack rule, while the chain runs: a rack kept that hasn't
    /// subscribed to chain-block within [`RACK_WITHIN`] of its chain gossip
    /// stream opening counts as lost. It is let go and left out of draws
    /// for [`LEFT_OUT_FOR`], and the next [`Links::look`] draws one more for
    /// its place at once (at most one draw a minute). Each place apart.
    ///
    /// The no-rack guard: once every relay of the list but this one and the
    /// racks kept in the other places was let go by this rule within
    /// [`LEFT_OUT_FOR`], the list has no other rack to find, and this one
    /// stays.
    pub fn rack_rule(&mut self, chain: &dyn ChainRoles, mono: u64) -> (Vec<Event>, Vec<Act>) {
        let (mut events, mut acts) = (Vec::new(), Vec::new());
        let Some(k) = self.home.as_mut() else { return (events, acts) };
        if !chain.running() {
            return (events, acts);
        }
        k.no_rack.retain(|(_, at)| mono < at + LEFT_OUT_FOR);
        for i in 0..KEPT_RACKS {
            let Some((r, _)) = k.places[i].kept else { continue };
            if chain.is_rack(&r) || chain.opened(&r).is_none_or(|t| mono < t + RACK_WITHIN) {
                continue;
            }
            let others = k.kept();
            let tried_all = k
                .relays
                .iter()
                .filter(|x| **x != r && !others.contains(x))
                .all(|x| k.no_rack.iter().any(|(p, _)| p == x));
            if tried_all {
                continue;
            }
            k.no_rack.push((r, mono));
            k.left_out.push((r, mono));
            let place = &mut k.places[i];
            place.kept = None;
            place.draw_at = Some(mono);
            place.empty_since = mono;
            k.let_go(r, &mut acts);
        }
        k.report(&mut events, &mut acts);
        (events, acts)
    }
}

impl Keep {
    /// The racks kept.
    fn kept(&self) -> BTreeSet<PeerId> {
        self.places.iter().filter_map(|p| p.kept.map(|(r, _)| r)).collect()
    }

    /// Place `i`'s racks that left, or a rack drawn for it and not up in
    /// time: the place freed, one more due at once.
    fn losses(&mut self, i: usize, up: &BTreeSet<PeerId>, mono: u64, acts: &mut Vec<Act>) {
        let lost = self.times.lost;
        // A rack drawn before the start's draw is asked only from then on.
        let asks = self.first_done || mono >= self.started + self.times.first;
        let ask = self.next_ask;
        let place = &mut self.places[i];
        let mut gone = Vec::new();
        if let Some((r, _)) = place.kept.filter(|(r, _)| !up.contains(r)) {
            place.kept = None;
            gone.push(r);
        }
        if let Some((r, _)) = place.asking.filter(|(r, _)| !up.contains(r)) {
            place.asking = None;
            gone.push(r);
        }
        if place.held.is_some_and(|r| !up.contains(&r)) {
            place.held = None;
        }
        let mut never_up = None;
        let mut asked = false;
        if let Some((r, at)) = place.drawn {
            if up.contains(&r) && asks {
                place.drawn = None;
                place.asking = Some((r, ask));
                acts.push(Act::AskKeep(r, ask));
                asked = true;
            } else if !up.contains(&r) && mono >= at + lost {
                // Up but not yet to be asked (before the start's draw) is
                // not never up.
                place.drawn = None;
                never_up = Some(r);
            }
        }
        if !gone.is_empty() || never_up.is_some() {
            if place.kept.is_none() {
                place.empty_since = mono;
            }
            place.draw_at = Some(mono);
        }
        if asked {
            self.next_ask += 1;
        }
        for r in gone.into_iter().chain(never_up) {
            self.left_out.push((r, mono));
            if never_up == Some(r) {
                self.let_go(r, acts);
            }
        }
    }

    /// Place `i`, empty: one of the plan's relays up that no place holds,
    /// drawn at random, asked to keep this home.
    fn ask_one_up(&mut self, i: usize, up: &BTreeSet<PeerId>, rand: u64, acts: &mut Vec<Act>) {
        if !self.places[i].empty() {
            return;
        }
        let free: Vec<PeerId> = self
            .plan
            .iter()
            .map(|(r, _)| *r)
            .filter(|r| up.contains(r) && !self.places.iter().any(|p| p.holds(r)))
            .collect();
        if free.is_empty() {
            return;
        }
        let r = free[(rand % free.len() as u64) as usize];
        let ask = self.next_ask;
        self.next_ask += 1;
        self.places[i].asking = Some((r, ask));
        self.places[i].draw_at = None;
        acts.push(Act::AskKeep(r, ask));
    }

    /// Place `i`'s draws while Tor carries: one due (after a loss, the
    /// rack rule, a never-up draw or a Full or Refused answer); one for a
    /// place empty [`Keeping::lost`] with no free relay of the plan up; or
    /// the daily one, while no other place's is under way (the two kept and
    /// that one drawn fill the plan's [`PLAN_RELAYS`]). At most one in
    /// [`DRAW_AT_MOST_EVERY`], and those in place of a Full or Refused
    /// answer at most [`FULL_DRAWS_AN_HOUR`] an hour.
    fn draws(&mut self, i: usize, up: &BTreeSet<PeerId>, rand: u64, mono: u64, acts: &mut Vec<Act>) {
        let paced = self.last_draw.is_none_or(|t| mono >= t + DRAW_AT_MOST_EVERY);
        let place = &self.places[i];
        let capped = place.after_full && self.full_draws.len() >= FULL_DRAWS_AN_HOUR;
        let want = if place.empty() {
            let due = place.draw_at.is_some_and(|t| mono >= t);
            let idle = place.draw_at.is_none()
                && mono >= place.empty_since + self.times.lost
                && !self.plan.iter().any(|(r, _)| up.contains(r) && !self.places.iter().any(|p| p.holds(r)));
            due || idle
        } else {
            // One place at a time: while the other's daily draw is out, the
            // two kept and the one drawn hold the plan's 3 (PLAN_RELAYS), so
            // this draw finds no room until that one answers or goes.
            place.kept.is_some_and(|(_, at)| mono >= at + self.times.every)
                && place.drawn.is_none()
                && place.asking.is_none()
        };
        if !paced || !want || capped || !self.draw(i, rand, mono, acts) {
            return;
        }
        let place = &mut self.places[i];
        let after_full = std::mem::take(&mut place.after_full);
        place.draw_at = None;
        if place.kept.is_none() {
            place.empty_since = mono;
        }
        if after_full {
            self.full_draws.push(mono);
        }
    }

    /// One more relay into the plan for place `i`, drawn with `rand` among
    /// those not in it, leaving out those left out lately while any other
    /// is left; a full plan lets its oldest relay no place holds go first,
    /// and with none such, nothing is drawn.
    fn draw(&mut self, i: usize, rand: u64, mono: u64, acts: &mut Vec<Act>) -> bool {
        let free: Vec<PeerId> =
            self.relays.iter().filter(|r| !self.plan.iter().any(|(p, _)| p == *r)).copied().collect();
        let fresh: Vec<PeerId> = free.iter().filter(|r| !self.left_out.iter().any(|(p, _)| p == *r)).copied().collect();
        let Some(&n) = start_relays(if fresh.is_empty() { &free } else { &fresh }, rand, 1).first() else {
            return false;
        };
        if self.plan.len() >= PLAN_RELAYS {
            let Some(&(old, _)) = self.plan.iter().find(|(r, _)| !self.places.iter().any(|p| p.holds(r))) else {
                return false;
            };
            self.release(old, acts);
        }
        self.last_draw = Some(mono);
        self.plan.push((n, mono));
        self.places[i].drawn = Some((n, mono));
        acts.push(Act::AddRelay(n));
        true
    }

    /// `r` out of the plan and closed, unless a place holds it, or it is a
    /// start relay before the start's draw.
    fn let_go(&mut self, r: PeerId, acts: &mut Vec<Act>) {
        let held = self.places.iter().any(|p| p.holds(&r)) || (!self.first_done && self.start.contains(&r));
        if !held && self.plan.iter().any(|(p, _)| *p == r) {
            self.release(r, acts);
        }
    }

    /// Every relay of the plan [`Keep::let_go`] would let go: none a place
    /// holds, nor a start relay before the start's draw; and none while a
    /// place is empty, whose old rack, lost in an outage and redialed, is
    /// asked again once it is back.
    fn let_go_unheld(&mut self, acts: &mut Vec<Act>) {
        if self.places.iter().any(Place::empty) {
            return;
        }
        let plan: Vec<PeerId> = self.plan.iter().map(|(r, _)| *r).collect();
        for r in plan {
            self.let_go(r, acts);
        }
    }

    fn release(&mut self, r: PeerId, acts: &mut Vec<Act>) {
        self.plan.retain(|(p, _)| *p != r);
        acts.push(Act::ReleaseRelay(r));
    }

    /// What changed in the racks kept, told: to the book, its relay link
    /// (the one it holds while it is kept, else the first kept); to the
    /// driver, the racks kept.
    fn report(&mut self, events: &mut Vec<Event>, acts: &mut Vec<Act>) {
        let kept = self.kept();
        let link = self.book_link.filter(|r| kept.contains(r)).or_else(|| kept.first().copied());
        if link != self.book_link {
            if let Some(old) = self.book_link {
                events.push(Event::Disconnected { peer: Peer(old) });
            }
            if let Some(new) = link {
                events.push(Event::Connected { peer: Peer(new), link: Link::Relay });
            }
            self.book_link = link;
        }
        if kept != self.reported {
            acts.push(Act::KeptRacks(kept.clone()));
            self.reported = kept;
        }
    }
}

/// What the book hears of the holder's peers at a start: a peer no longer
/// listed, or listed at another address, removed; one listed and not in
/// the book (again), added.
pub fn holder_events(b: &Book, holder: &[(PeerId, String)]) -> Vec<Event> {
    let listed = |p: &Peer, addr: &str| holder.iter().any(|(h, a)| *h == p.0 && a == addr);
    let mut events: Vec<Event> =
        b.added.iter().filter(|a| !listed(&a.peer, &a.addr)).map(|a| Event::Removed { peer: a.peer }).collect();
    for (p, addr) in holder {
        if !b.added.iter().any(|a| a.peer.0 == *p && a.addr == *addr) {
            events.push(Event::Added { peer: Peer(*p), addr: addr.clone() });
        }
    }
    events
}

/// The driver's ask number `ask` of `rack` through `keep`: its answer, or
/// [`KeepAnswer::Refused`] once [`KEEP_ASK_WITHIN`] passes with none,
/// sent on `tx` with the number.
async fn ask_and_tell(
    keep: Arc<dyn KeepRacks>,
    rack: PeerId,
    ask: u64,
    tx: tokio::sync::mpsc::Sender<(PeerId, u64, KeepAnswer)>,
) {
    let answer = ask_keep(&*keep, rack, KEEP_ASK_WITHIN).await;
    let _ = tx.send((rack, ask, answer)).await;
}

/// A random number, from the system's source.
pub(crate) fn random() -> u64 {
    let mut b = [0u8; 8];
    let _ = getrandom::fill(&mut b);
    u64::from_le_bytes(b)
}

/// A dial's end: whom, where, for what, how, and the connection it opened.
type DialDone = (Peer, String, Purpose, DialEnd, Option<ConnectionId>);

/// Carries out one dial of the book's on `handle`. An outbound pick or a
/// check of a peer up already is not dialed ([`dials`]).
async fn dial(handle: p2p::HostHandle, peer: Peer, addr: String, purpose: Purpose, d: Drive) -> DialDone {
    let up = handle.peers().borrow().up.contains(&peer.0);
    if !dials(purpose, up) {
        return (peer, addr, purpose, DialEnd::Up, None);
    }
    let Some(a) = (d.addr_of)(&addr) else { return (peer, addr, purpose, DialEnd::Refused, None) };
    let (end, conn) = match handle.dial_tracked_conn(peer.0, vec![a]).await {
        Ok(Some((conn, rx))) => match rx.await {
            Ok(outcome) => (DialEnd::Ended { outcome, tor_ready: (d.tor_ready)() }, Some(conn)),
            Err(_) => (DialEnd::Gone, None),
        },
        Ok(None) | Err(p2p::HostError::Stopped) => (DialEnd::Gone, None),
        Err(_) => (DialEnd::Refused, None),
    };
    (peer, addr, purpose, end, conn)
}

fn every(period: Duration) -> tokio::time::Interval {
    let mut t = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    t
}

/// Drives `book` on its host (`handle`) until the host stops or `alive`
/// says it was rebuilt: the holder's peers and a start, then ticks and,
/// with [`Drive::outbound`], outbound checks and rotations; the book's
/// dials carried out and their ends stepped back in; the outbound peers
/// it dialed and, at a home, the relay connection kept, as they come and
/// go ([`Links`]). The book is saved once a minute after a change, and at
/// the end.
pub async fn drive(
    book: Arc<BookShell>,
    handle: p2p::HostHandle,
    d: Drive,
    clock: Arc<dyn node_api::Clock>,
    alive: impl Fn() -> bool,
) {
    book.set_relays(d.relays.iter().copied().collect());
    let (tx, mut rx) = tokio::sync::mpsc::channel::<DialDone>(256);
    let (keep_tx, mut keep_rx) = tokio::sync::mpsc::channel::<(PeerId, u64, KeepAnswer)>(16);
    // The relays let go and taken back, in the book's order, so a release
    // and a later draw of the same relay never cross (0.31.1). A relay let
    // go is dialed by no one: the onion host's Kademlia dialed one again,
    // and the home held three relays. One drawn again is taken back before
    // the redial plan has it.
    let (relay_tx, mut relay_rx) = tokio::sync::mpsc::unbounded_channel::<(PeerId, bool)>();
    {
        let (h, add) = (handle.clone(), d.relay_add.clone());
        tokio::spawn(async move {
            while let Some((r, back)) = relay_rx.recv().await {
                if back {
                    let _ = h.take_back(r).await;
                    add(r);
                } else {
                    let _ = h.let_go(r).await;
                }
            }
        });
    }
    let mut links = match &d.start_relays {
        Some(start) => Links::home(&d.relays, start, book.mono(), d.keeping),
        None => Links::default(),
    };
    let mut queue: VecDeque<Event> = holder_events(&book.snapshot(), &d.holder).into();
    queue.push_back(Event::Started { rand: random() });
    let mut acts: Vec<Act> = Vec::new();
    let mut peers = handle.peers();
    let (mut tick, mut rotate, mut need, mut save) = (every(d.tick), every(d.rotate), every(d.need), every(SAVE_EVERY));
    let mut glance = every(LOOK_EVERY);
    let mut racks = RackCount::default();
    let mut kept = KeptWatch::default();
    loop {
        if !alive() {
            book.save();
            return;
        }
        while let Some(e) = queue.pop_front() {
            acts.extend(book.step(e, clock.now()).into_iter().filter_map(|f| links.effect(f)));
        }
        for act in acts.drain(..) {
            let h = handle.clone();
            match act {
                Act::Dial { peer, addr, purpose } => {
                    let (d, tx) = (d.clone(), tx.clone());
                    tokio::spawn(async move {
                        let _ = tx.send(dial(h, peer, addr, purpose, d).await).await;
                    });
                }
                Act::Close(conn) => {
                    tokio::spawn(async move {
                        let _ = h.close_connection(conn).await;
                    });
                }
                Act::AddRelay(r) => {
                    let _ = relay_tx.send((r, true));
                }
                Act::ReleaseRelay(r) => {
                    (d.relay_release)(r);
                    let _ = relay_tx.send((r, false));
                }
                Act::AskKeep(r, ask) => {
                    tokio::spawn(ask_and_tell(d.keep.clone(), r, ask, keep_tx.clone()));
                }
                // The chain node's delivery side; the signal is published
                // below, once a change.
                Act::KeptRacks(racks) => d.keep.set_kept_racks(racks),
            }
        }
        let mut look = false;
        tokio::select! {
            Some((rack, ask, answer)) = keep_rx.recv() => {
                tracing::debug!(%rack, ask, ?answer, "address book: a rack's answer to keep this home");
                let (events, more) = links.answered_ask(rack, ask, answer, book.mono());
                queue.extend(events);
                acts.extend(more);
            }
            Some((peer, addr, purpose, end, conn)) = rx.recv() => {
                tracing::debug!(peer = %peer.0, ?purpose, ?end, "address book dial ended");
                let (events, close) = links.dialed(peer, addr, purpose, end, conn);
                queue.extend(events);
                acts.extend(close.map(Act::Close));
            }
            _ = tick.tick() => {
                queue.push_back(Event::Tick { rand: random() });
                look = true;
            }
            _ = need.tick(), if d.outbound => queue.push_back(Event::NeedOutbound { rand: random() }),
            _ = rotate.tick(), if d.outbound => queue.push_back(Event::Rotate { rand: random() }),
            _ = save.tick() => book.save_if_due(),
            _ = glance.tick() => look = true,
            changed = peers.changed() => {
                if changed.is_err() {
                    book.save();
                    return;
                }
                let _ = peers.borrow_and_update();
                look = true;
            }
        }
        if look {
            let up = peers.borrow().up.clone();
            let mono = book.mono();
            let (events, more) = links.rack_rule(&*d.chain, mono);
            queue.extend(events);
            acts.extend(more);
            let (events, more) = links.look(&up, random(), mono, (d.tor_carries)());
            queue.extend(events);
            acts.extend(more);
            let n = up.iter().filter(|p| d.chain.is_rack(p)).count();
            match racks.see(d.chain.running(), n, mono) {
                Some(RackChange::NoneConnected) => tracing::warn!(
                    chain_racks = 0,
                    "chain: no rack is connected; blocks come from other homes or by catch-up until one is"
                ),
                Some(RackChange::Back { racks: n, after_s }) => {
                    tracing::info!(chain_racks = n, after_s, "chain: a rack is connected again")
                }
                None => {}
            }
        }
        // The racks kept, published once a change.
        if let Some(now) = kept.changed(links.kept_now()) {
            let racks = kept_racks_at(&now, book.mono(), clock.now());
            tracing::debug!(?racks, "address book: the racks kept");
            d.kept_racks.send_replace(racks);
        }
    }
}

/// A book read from disk fits `cfg`: its slots are the sizes `cfg` gives.
fn fits(cfg: &Cfg, b: &Book) -> bool {
    let fresh = Book::new(cfg, b.key);
    b.new.len() == fresh.new.len() && b.tried.len() == fresh.tried.len()
}

fn fresh_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    let _ = getrandom::fill(&mut k);
    k
}

/// Writes `bytes` to `path`: a temporary file beside it, synced, renamed,
/// and on Unix the folder synced, so a power loss leaves the old file or
/// the new one, never part of either.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::io::Write;
    let io = |e: std::io::Error| e.to_string();
    let dir = path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    std::fs::create_dir_all(&dir).map_err(io)?;
    // A file of each save's own: two books of one process (a network
    // stopped and another started) never write the same one.
    static SAVES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = SAVES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = dir.join(format!(".addrbook.{}.{n}.tmp", std::process::id()));
    let mut f = std::fs::File::create(&tmp).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io)?;
    #[cfg(unix)]
    std::fs::File::open(&dir).and_then(|d| d.sync_all()).map_err(io)?;
    Ok(())
}

/// Where a host keeps its address book: beside its stable identity,
/// `<data>/p2p/addrbook`.
pub fn book_path(identity: &Path) -> PathBuf {
    identity.with_file_name("addrbook")
}

/// Keep-two's traces for the Lean lane (`crates/node-net/vectors/keep_two.json`).
#[cfg(test)]
mod keep_traces;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sm::address_book::{Rule, Via};
    use p2p::Keypair;

    const T: u64 = 1_794_000_000;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-net-book-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d.join("p2p").join("addrbook")
    }

    fn peer(i: u8) -> Peer {
        Peer(Keypair::ed25519_from_bytes([i; 32]).unwrap().public().to_peer_id())
    }

    fn learned(i: u8) -> Event {
        let record = Rec {
            peer: peer(i),
            seq: 1,
            expires: T + 5 * 3600,
            state: crate::records::RecordState::Open,
            addrs: vec![format!("/onion3/{:0>56}:6529", i)],
            bytes: vec![i],
        };
        Event::Learned { record, source: peer(i), via: Via::Inbound }
    }

    /// The monotonic time never goes back: from the larger of the saved
    /// time and the system time, a restart continues it.
    #[test]
    fn the_monotonic_time_never_goes_back_across_a_restart() {
        assert_eq!(Mono::start(5_000, 4_000).now(), 5_000, "the system clock behind the saved time");
        assert_eq!(Mono::start(5_000, 9_000).now(), 9_000, "ahead: it jumps forward once");
        let path = dir("mono");
        let cfg = Cfg::relay_first_hand(Rule::Teller);
        let b = BookShell::open(cfg, path.clone(), T + 10_000);
        assert!(b.now(T).mono >= T + 10_000);
        b.save();
        // Restarted with the system clock a day back: the time goes on.
        let again = BookShell::open(cfg, path, T - 86_400);
        assert!(again.now(T).mono >= T + 10_000, "never back");
    }

    /// The book comes back from its file: its entries and key; and a
    /// file that isn't one starts an empty book that keeps the key it
    /// can read. Without the save, the entry is gone.
    #[test]
    fn the_book_comes_back_from_its_file() {
        let path = dir("file");
        let cfg = Cfg::relay_first_hand(Rule::Teller);
        let b = BookShell::open(cfg, path.clone(), T);
        b.step(learned(3), T);
        let key = b.snapshot().key;
        b.save();
        let again = BookShell::open(cfg, path.clone(), T);
        assert!(again.snapshot().entries.contains_key(&peer(3)));
        assert_eq!(again.snapshot().key, key);
        // Damaged past its key: an empty book, the key kept.
        let text = std::fs::read_to_string(&path).unwrap();
        let cut = text.find("\"entries\"").unwrap();
        std::fs::write(&path, format!("{}\"entries\":7}}}}", &text[..cut])).unwrap();
        let damaged = BookShell::open(cfg, path.clone(), T);
        assert!(damaged.snapshot().entries.is_empty());
        assert_eq!(damaged.snapshot().key, key, "the key kept");
        // Not JSON at all: a new key.
        std::fs::write(&path, b"not a book").unwrap();
        let fresh = BookShell::open(cfg, path, T);
        assert!(fresh.snapshot().entries.is_empty());
        assert_ne!(fresh.snapshot().key, key);
    }

    /// Another version's book, or one of another size, starts empty with
    /// its key.
    #[test]
    fn another_version_or_size_starts_an_empty_book() {
        let path = dir("version");
        let relay = Cfg::relay_first_hand(Rule::Teller);
        let b = BookShell::open(relay, path.clone(), T);
        b.step(learned(4), T);
        let key = b.snapshot().key;
        b.save();
        let smaller = Cfg { tried_buckets: 8, ..relay };
        let other = BookShell::open(smaller, path.clone(), T);
        assert!(other.snapshot().entries.is_empty(), "another size");
        assert_eq!(other.snapshot().key, key);
        let text = std::fs::read_to_string(&path).unwrap().replacen(
            &format!("\"version\":{BOOK_FILE_VERSION}"),
            "\"version\":1",
            1,
        );
        std::fs::write(&path, text).unwrap();
        let old = BookShell::open(relay, path, T);
        assert!(old.snapshot().entries.is_empty(), "another version");
        assert_eq!(old.snapshot().key, key);
    }

    /// The machine's version 4 left the saved book as it was: a home's book
    /// saved by the version-3 code (`vectors/home_book_v3.json`, written at
    /// draft A) loads whole, its peers intact, and is saved again as
    /// file version 3.
    ///
    /// No generator is committed. The fixture was written by a throwaway
    /// test added to this module, run with `cargo test -p
    /// node-net --lib -- --ignored --exact book::tests::write_v3_book_fixture`.
    /// That test:
    /// - opened `BookShell::open(Cfg { relay_sourced: true,
    ///   ..Cfg::home(Rule::Teller) }, dir("v3fixture"), T)`;
    /// - stepped `learned(i)` for i in 3..=12 at T, then
    ///   `Added { peer(20), "/onion3/0…020:6529" }` and `Started { rand: 7 }`;
    /// - stepped `NeedOutbound { rand: r }` for r in 0..6 at T + 10(r + 1),
    ///   answering each `Dial` with `Dialed { Reached }` and
    ///   `Connected { Mesh }` a second later;
    /// - stepped `Tick { rand: 3 }` 120 s after the last;
    /// - saved, and copied the file.
    #[test]
    fn a_home_book_saved_by_version_3_loads_whole() {
        let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("vectors").join("home_book_v3.json");
        let bytes = std::fs::read(&fixture).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(saved["version"], 3, "saved by the version-3 code");
        let path = dir("v3");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &bytes).unwrap();
        let cfg = Cfg { relay_sourced: true, ..Cfg::home(Rule::Teller) };
        let b = BookShell::open(cfg, path.clone(), T);
        let loaded = serde_json::to_value(b.snapshot()).unwrap();
        assert_eq!(loaded, saved["book"], "the whole book");
        let filled = |k: &str| loaded[k].as_array().unwrap().iter().filter(|x| !x.is_null()).count();
        assert_eq!((b.snapshot().entries.len(), filled("new"), filled("tried")), (8, 2, 6), "its peers");
        assert_eq!(loaded["added"].as_array().map(Vec::len), Some(1), "the peer added by hand");
        b.save();
        let again: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(again["version"], 3, "saved as file version 3");
        assert_eq!(again["book"], saved["book"]);
    }

    fn pid(i: u8) -> PeerId {
        peer(i).0
    }

    fn set(ps: &[u8]) -> BTreeSet<PeerId> {
        ps.iter().map(|i| pid(*i)).collect()
    }

    fn conn(i: usize) -> Option<ConnectionId> {
        Some(ConnectionId::new_unchecked(i))
    }

    fn reached() -> DialEnd {
        DialEnd::Ended { outcome: p2p::sm::peer_table::Outcome::Identified, tor_ready: true }
    }

    /// A dial's end, as the book takes it: a failure of this host's own
    /// (its limits, or any while Arti isn't ready) never counts; a missing
    /// descriptor waits its two minutes; an address the host won't dial
    /// counts; a stopped host tells nothing.
    #[test]
    fn a_dials_end_is_the_books_outcome() {
        use p2p::sm::peer_table::{FailKind, Outcome as Ended};
        let ended = |outcome, tor_ready| outcome_of(DialEnd::Ended { outcome, tor_ready });
        assert_eq!(ended(Ended::Identified, true), Some(Outcome::Reached));
        assert_eq!(outcome_of(DialEnd::Up), Some(Outcome::Reached));
        assert_eq!(ended(Ended::Failed(FailKind::Denied), true), Some(Outcome::Failed(Fail::TorNotReady)));
        assert_eq!(ended(Ended::Failed(FailKind::Timeout), false), Some(Outcome::Failed(Fail::TorNotReady)));
        assert_eq!(ended(Ended::Failed(FailKind::NotFound), true), Some(Outcome::Failed(Fail::OnionNotFound)));
        assert_eq!(ended(Ended::Failed(FailKind::Timeout), true), Some(Outcome::Failed(Fail::Other)));
        assert_eq!(ended(Ended::ClosedBeforeIdentify, true), Some(Outcome::Failed(Fail::Other)));
        assert_eq!(ended(Ended::OtherNetwork, true), Some(Outcome::Failed(Fail::Other)));
        assert_eq!(outcome_of(DialEnd::Refused), Some(Outcome::Failed(Fail::Other)));
        assert_eq!(outcome_of(DialEnd::Gone), None);
    }

    /// A feeler dials a peer up already, to prove its record's address; an
    /// outbound pick or a check of a peer up doesn't.
    #[test]
    fn only_a_feeler_dials_a_peer_up_already() {
        for p in [Purpose::Feeler, Purpose::Check, Purpose::Outbound] {
            assert!(dials(p, false), "{p:?}");
        }
        assert!(dials(Purpose::Feeler, true));
        assert!(!dials(Purpose::Check, true));
        assert!(!dials(Purpose::Outbound, true));
    }

    /// A feeler or a check that dialed and reached closes its own
    /// connection, and no other; one that failed, or a check of a peer up
    /// that wasn't dialed, closes nothing; an outbound pick that reached
    /// is connected for the book and its connection kept.
    #[test]
    fn a_feeler_closes_its_own_connection_once_it_reached() {
        let mut l = Links::default();
        let addr = || "/onion3/x:6529".to_string();
        for (i, purpose) in [(1, Purpose::Feeler), (2, Purpose::Check)] {
            let (ev, close) = l.dialed(peer(5), addr(), purpose, reached(), conn(i));
            assert_eq!(close, conn(i), "{purpose:?}");
            assert_eq!(ev, vec![Event::Dialed { peer: peer(5), addr: addr(), outcome: Outcome::Reached, purpose }]);
        }
        let failed = DialEnd::Ended {
            outcome: p2p::sm::peer_table::Outcome::Failed(p2p::sm::peer_table::FailKind::Timeout),
            tor_ready: true,
        };
        assert_eq!(l.dialed(peer(7), addr(), Purpose::Feeler, failed, conn(3)).1, None);
        assert_eq!(l.dialed(peer(5), addr(), Purpose::Check, DialEnd::Up, None).1, None);
        let (ev, close) = l.dialed(peer(6), addr(), Purpose::Outbound, reached(), conn(4));
        assert_eq!(close, None);
        assert_eq!(ev[1], Event::Connected { peer: peer(6), link: Link::Mesh });
    }

    /// The book's Close closes the connection its own dial opened and no
    /// other; an outbound pick that was up already is forgotten, never
    /// disconnected; either way it is no longer the book's.
    #[test]
    fn the_books_close_closes_only_its_own_connection() {
        let mut l = Links::default();
        l.dialed(peer(6), "a".into(), Purpose::Outbound, reached(), conn(9));
        l.dialed(peer(8), "a".into(), Purpose::Outbound, DialEnd::Up, None);
        assert_eq!(l.effect(Effect::Close(peer(6))), Some(Act::Close(ConnectionId::new_unchecked(9))));
        assert_eq!(l.effect(Effect::Close(peer(8))), None, "up already: forgotten");
        assert_eq!(l.effect(Effect::Close(peer(5))), None, "never the book's");
        assert!(l.look(&set(&[]), 0, 0, true).0.is_empty(), "forgotten: no Disconnected for them");
    }

    /// An outbound peer that leaves is disconnected for the book; peers
    /// the book never dialed are not its news.
    #[test]
    fn an_outbound_peer_that_leaves_is_disconnected_for_the_book() {
        let mut l = Links::default();
        l.dialed(peer(6), "a".into(), Purpose::Outbound, reached(), conn(1));
        assert!(l.look(&set(&[6, 9]), 0, 0, true).0.is_empty());
        assert_eq!(l.look(&set(&[9]), 0, 0, true).0, vec![Event::Disconnected { peer: peer(6) }]);
        assert!(l.look(&set(&[]), 0, 0, true).0.is_empty(), "once");
    }

    const K: Keeping = Keeping { first: 600, lost: 300, every: address_book::DAY };

    fn relays() -> Vec<PeerId> {
        (1..=6).map(pid).collect()
    }

    fn asked(acts: &[Act]) -> Vec<PeerId> {
        acts.iter().filter_map(|a| if let Act::AskKeep(r, _) = a { Some(*r) } else { None }).collect()
    }

    fn added(acts: &[Act]) -> Vec<PeerId> {
        acts.iter().filter_map(|a| if let Act::AddRelay(r) = a { Some(*r) } else { None }).collect()
    }

    fn released(acts: &[Act]) -> Vec<PeerId> {
        acts.iter().filter_map(|a| if let Act::ReleaseRelay(r) = a { Some(*r) } else { None }).collect()
    }

    /// A home of `relays` whose three start relays are all up at ten
    /// minutes, the two asked answering `answer`: the home and the two.
    fn two_asked(relays: &[PeerId], answer: KeepAnswer) -> (Links, PeerId, PeerId) {
        let mut l = Links::home(relays, &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(a, answer, 601);
        l.answered(b, answer, 601);
        (l, a, b)
    }

    /// A home keeps two of the relays dialed at the start: ten minutes on,
    /// two different ones drawn at random among those up are asked to keep
    /// it, and the third is let go; none asked before. Each kept once it
    /// answers Kept, the racks kept told each time, the book told of one.
    /// With one up then, it is asked and another drawn for the other place
    /// at once, never one of the start's relays not up. A rack or a relay
    /// keeps none.
    #[test]
    fn a_home_keeps_two_of_its_start_relays_and_lets_the_third_go() {
        let start = [pid(1), pid(2), pid(3)];
        let mut l = Links::home(&relays(), &start, 0, K);
        assert!(l.look(&set(&[1, 2, 3]), 7, 599, true).1.is_empty(), "none asked before ten minutes");
        let (_, acts) = l.look(&set(&[1, 2, 3]), 7, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        assert_ne!(a, b, "two different racks");
        let third = *start.iter().find(|r| **r != a && **r != b).unwrap();
        assert_eq!(released(&acts), vec![third]);
        assert!(l.kept_racks().is_empty(), "none kept before an answer");
        let (ev, acts) = l.answered(a, KeepAnswer::Kept, 610);
        assert_eq!(ev, vec![Event::Connected { peer: Peer(a), link: Link::Relay }]);
        assert_eq!(acts, vec![Act::KeptRacks(BTreeSet::from([a]))]);
        let (ev, acts) = l.answered(b, KeepAnswer::Kept, 611);
        assert!(ev.is_empty(), "the book holds one relay link: {ev:?}");
        assert_eq!(acts, vec![Act::KeptRacks(BTreeSet::from([a, b]))]);
        assert_eq!(l.kept_racks(), BTreeSet::from([a, b]));
        assert!(l.look(&set(&[1, 2, 3]), 0, 700, true).1.is_empty(), "nothing more while both are kept");
        let pairs: BTreeSet<Vec<PeerId>> = (0..16)
            .map(|rand| {
                let mut l = Links::home(&relays(), &start, 0, K);
                let mut got = asked(&l.look(&set(&[1, 2, 3]), rand, 600, true).1);
                got.sort();
                got
            })
            .collect();
        assert!(pairs.len() > 1, "drawn at random: {pairs:?}");
        // One up at ten minutes: whatever the draw, never a start relay
        // not up.
        for rand in 0..32 {
            let mut one = Links::home(&relays(), &start, 0, K);
            let (_, acts) = one.look(&set(&[2]), rand, 600, true);
            assert_eq!(asked(&acts), vec![pid(2)]);
            assert_eq!(released(&acts), vec![pid(1), pid(3)]);
            let [n] = added(&acts)[..] else { panic!("{acts:?}") };
            assert!(![pid(1), pid(2), pid(3)].contains(&n), "never a start relay not up: {n} at {rand}");
        }
        let mut rack = Links::default();
        assert!(rack.look(&set(&[1, 2]), 0, 0, true).0.is_empty(), "a rack or a relay keeps none");
        assert!(rack.kept_racks().is_empty());
    }

    /// A rack kept lost: one more drawn for its place at once, never the
    /// other kept rack nor one lost within the hour; asked once up. The
    /// other rack lost within a minute of that draw: its place waits out
    /// the minute, and its draw into the full plan lets the oldest relay no
    /// place holds go first, so the plan never holds more than 3. Once a
    /// place answers Kept, the lost rack still in the plan goes too.
    #[test]
    fn a_lost_racks_place_is_redrawn_at_once_and_never_doubles_up() {
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
        let (_, acts) = l.look(&BTreeSet::from([b]), 5, 700, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b].contains(&n));
        assert_eq!(acts.last(), Some(&Act::KeptRacks(BTreeSet::from([b]))));
        assert_eq!(l.kept_racks(), BTreeSet::from([b]), "the other place kept");
        let (_, acts) = l.look(&BTreeSet::from([b, n]), 0, 710, true);
        assert_eq!(asked(&acts), vec![n]);
        // b lost 20 s after the draw, n not yet answered: its place waits
        // out the minute.
        assert!(added(&l.look(&BTreeSet::from([n]), 6, 720, true).1).is_empty(), "within the minute");
        assert!(added(&l.look(&BTreeSet::from([n]), 6, 759, true).1).is_empty());
        let (_, acts) = l.look(&BTreeSet::from([n]), 6, 760, true);
        let [m] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b, n].contains(&m), "never the other kept rack, nor one lost within the hour");
        assert_eq!(released(&acts), vec![a], "the oldest no place holds goes first");
        assert!(l.plan().len() <= PLAN_RELAYS);
        // n kept: b, lost and still in the plan, goes.
        let (_, acts) = l.answered(n, KeepAnswer::Kept, 761);
        assert_eq!(released(&acts), vec![b]);
        assert_eq!(l.kept_racks(), BTreeSet::from([n]));
        assert_eq!(l.plan(), vec![n, m]);
    }

    /// M1: a rack lost stays in the redial plan, so it is redialed; once
    /// its place has another rack kept (Kept or Unsupported) it is let go
    /// at once, back or not, and the home holds two relay connections, not
    /// three. A start relay before the start's draw stays (the test after
    /// next).
    #[test]
    fn a_lost_rack_redialed_is_let_go_once_its_place_is_kept_again() {
        for answer in [KeepAnswer::Kept, KeepAnswer::Unsupported] {
            let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
            let (_, acts) = l.look(&BTreeSet::from([b]), 5, 700, true);
            let [c] = added(&acts)[..] else { panic!("{acts:?}") };
            assert!(l.plan().contains(&a), "the lost rack stays in the plan, redialed");
            // a back before c answers: no place holds it, and it isn't
            // asked, its place being c's.
            let (_, acts) = l.look(&BTreeSet::from([a, b, c]), 0, 710, true);
            assert_eq!(asked(&acts), vec![c]);
            let (_, acts) = l.answered(c, answer, 711);
            assert_eq!(released(&acts), vec![a], "{answer:?}: let go at once");
            assert_eq!(l.plan(), vec![b, c]);
            assert_eq!(l.kept_racks(), BTreeSet::from([b, c]));
        }
    }

    /// N2: after an outage, a place's redraw kept before the other place's
    /// old rack is back lets nothing go while that place is empty: the old
    /// racks stay in the plan, and the one back is asked again; once both
    /// places are kept, the rest of the plan goes (M1).
    #[test]
    fn after_an_outage_a_place_kept_first_leaves_the_other_places_old_rack_to_come_back() {
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
        // Both lost while Tor doesn't carry; once it does, one place drawn.
        l.look(&BTreeSet::new(), 0, 700, false);
        let (_, acts) = l.look(&BTreeSet::new(), 3, 800, true);
        let [c] = added(&acts)[..] else { panic!("{acts:?}") };
        let (_, acts) = l.look(&BTreeSet::from([c]), 0, 810, true);
        assert_eq!(asked(&acts), vec![c]);
        let (_, acts) = l.answered(c, KeepAnswer::Kept, 811);
        assert!(released(&acts).is_empty(), "a place still empty: nothing let go: {acts:?}");
        assert!(l.plan().contains(&a) && l.plan().contains(&b));
        // b back before the other place's draw is due: asked again.
        let (_, acts) = l.look(&BTreeSet::from([c, b]), 0, 820, true);
        assert_eq!(asked(&acts), vec![b]);
        let (_, acts) = l.answered(b, KeepAnswer::Kept, 821);
        assert_eq!(released(&acts), vec![a], "both kept: the rest of the plan goes");
        assert_eq!(l.kept_racks(), BTreeSet::from([b, c]));
    }

    /// N3: answers are matched by ask, not by rack. A rack asked, lost
    /// before it answers, back and asked again: the first ask's time
    /// running out, or its late answer, changes nothing and reports
    /// nothing, and no draw is made for it; the second ask's answer is
    /// taken. So for a start relay asked at the start's draw, and for a
    /// rack drawn and asked once up.
    #[test]
    fn an_answer_to_an_older_ask_of_the_same_rack_changes_nothing() {
        let asks = |acts: &[Act]| -> Vec<(PeerId, u64)> {
            acts.iter().filter_map(|a| if let Act::AskKeep(r, n) = a { Some((*r, *n)) } else { None }).collect()
        };
        let mut l = Links::home(&relays(), &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [(a, first), (b, nb)] = asks(&acts)[..] else { panic!("{acts:?}") };
        l.answered_ask(b, nb, KeepAnswer::Kept, 601);
        // a lost before it answers, Tor not carrying, then back: asked again.
        l.look(&BTreeSet::from([b]), 0, 610, false);
        let (_, acts) = l.look(&BTreeSet::from([a, b]), 0, 620, false);
        let [(again, second)] = asks(&acts)[..] else { panic!("{acts:?}") };
        assert_eq!(again, a);
        assert_ne!(second, first);
        let nothing = (Vec::<Event>::new(), Vec::<Act>::new());
        assert_eq!(l.answered_ask(a, first, KeepAnswer::Refused, 630), nothing, "the first ask's time ran out");
        assert_eq!(l.answered_ask(a, first, KeepAnswer::Kept, 631), nothing, "the first ask's late answer");
        assert_eq!(l.kept_racks(), BTreeSet::from([b]));
        assert!(added(&l.look(&BTreeSet::from([a, b]), 0, 700, true).1).is_empty(), "still asking a: no draw");
        l.answered_ask(a, second, KeepAnswer::Kept, 701);
        assert_eq!(l.kept_racks(), BTreeSet::from([a, b]));
        // The same for a rack drawn, asked once up, lost and asked again.
        let (_, acts) = l.look(&BTreeSet::from([b]), 0, 800, true);
        let [d] = added(&acts)[..] else { panic!("{acts:?}") };
        let [(_, first)] = asks(&l.look(&BTreeSet::from([b, d]), 0, 810, true).1)[..] else { panic!() };
        l.look(&BTreeSet::from([b]), 0, 820, false);
        let [(again, second)] = asks(&l.look(&BTreeSet::from([b, d]), 0, 830, false).1)[..] else { panic!() };
        assert_eq!(again, d);
        assert_ne!(second, first);
        assert_eq!(l.answered_ask(d, first, KeepAnswer::Refused, 840), nothing);
        assert!(added(&l.look(&BTreeSet::from([b, d]), 0, 900, true).1).is_empty(), "still asking d: no draw");
        l.answered_ask(d, second, KeepAnswer::Kept, 901);
        assert_eq!(l.kept_racks(), BTreeSet::from([b, d]));
    }

    /// L1: a rack drawn for a place before the start's draw that is up by
    /// then isn't taken for never up, however long the wait: it is asked
    /// at the start's draw.
    #[test]
    fn a_drawn_rack_up_before_the_start_draw_is_asked_then() {
        let k = Keeping { first: 600, lost: 100, every: address_book::DAY };
        let mut l = Links::home(&relays(), &[pid(1), pid(2), pid(3)], 0, k);
        let (_, acts) = l.look(&set(&[]), 0, 100, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        for t in [150, 200, 300, 599] {
            let (_, acts) = l.look(&BTreeSet::from([n]), 0, t, true);
            assert!(!released(&acts).contains(&n), "up, not never up: {t} {acts:?}");
        }
        let (_, acts) = l.look(&BTreeSet::from([n]), 0, 600, true);
        assert_eq!(asked(&acts), vec![n], "asked at the start's draw");
    }

    /// A rack lost while Tor doesn't carry: nothing drawn; once it carries,
    /// one at once.
    #[test]
    fn a_rack_lost_while_tor_doesnt_carry_is_replaced_once_it_does() {
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
        for t in [700, 800, 1700] {
            assert!(l.look(&BTreeSet::from([b]), 0, t, false).1.iter().all(|a| !matches!(a, Act::AddRelay(_))));
        }
        let (_, acts) = l.look(&BTreeSet::from([b]), 0, 1710, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b].contains(&n));
    }

    /// The coordinator's test: a home whose first kept rack answers Full
    /// holds its connection for announce and fetch, gets one more drawn for
    /// its place within the minute, never its other kept rack, and lets the
    /// Full one go once another answers Kept. With every rack full it stops
    /// at 6 draws an hour, a minute apart at least.
    #[test]
    fn a_full_rack_is_redrawn_at_most_six_times_an_hour() {
        let relays12: Vec<PeerId> = (1..=12).map(pid).collect();
        let mut l = Links::home(&relays12, &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(b, KeepAnswer::Kept, 601);
        let (_, acts) = l.answered(a, KeepAnswer::Full, 602);
        assert!(acts.is_empty(), "nothing kept changed: {acts:?}");
        let (_, acts) = l.look(&BTreeSet::from([a, b]), 1, 602, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b].contains(&n));
        assert!(!released(&acts).contains(&a), "its connection held");
        let (_, acts) = l.look(&BTreeSet::from([a, b, n]), 0, 610, true);
        assert_eq!(asked(&acts), vec![n]);
        let (_, acts) = l.answered(n, KeepAnswer::Kept, 611);
        assert_eq!(released(&acts), vec![a], "let go once another is kept");
        assert_eq!(l.kept_racks(), BTreeSet::from([b, n]));
        // Every rack full.
        let mut l = Links::home(&relays12, &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(b, KeepAnswer::Kept, 601);
        l.answered(a, KeepAnswer::Full, 602);
        let mut draws = Vec::new();
        let mut t = 602;
        while t < 602 + LEFT_OUT_FOR {
            let up: BTreeSet<PeerId> = l.plan().into_iter().collect();
            let (_, acts) = l.look(&up, t, t, true);
            for n in added(&acts) {
                assert_ne!(n, b, "never the other kept rack");
                draws.push(t);
            }
            for r in asked(&acts) {
                l.answered(r, KeepAnswer::Full, t);
            }
            assert!(l.plan().len() <= PLAN_RELAYS);
            t += 10;
        }
        assert_eq!(draws.len(), FULL_DRAWS_AN_HOUR, "{draws:?}");
        assert!(draws.windows(2).all(|w| w[1] >= w[0] + DRAW_AT_MOST_EVERY), "{draws:?}");
        assert_eq!(l.kept_racks(), BTreeSet::from([b]));
    }

    /// A rack that never answers.
    struct Silent;

    impl KeepRacks for Silent {
        fn keep_rack(&self, _: PeerId) -> futures::future::BoxFuture<'static, KeepAnswer> {
            Box::pin(futures::future::pending())
        }
        fn set_kept_racks(&self, _: BTreeSet<PeerId>) {}
    }

    /// A rack that answers at once.
    struct Answers(KeepAnswer);

    impl KeepRacks for Answers {
        fn keep_rack(&self, _: PeerId) -> futures::future::BoxFuture<'static, KeepAnswer> {
            let a = self.0;
            Box::pin(async move { a })
        }
        fn set_kept_racks(&self, _: BTreeSet<PeerId>) {}
    }

    /// M2: a rack that never answers the ask to keep this home is taken as
    /// Refused 30 s on, so its place is redrawn, never the other kept rack,
    /// and with every rack silent the draws stop at 6 an hour, as after
    /// Full. An answer in time goes through as it is.
    #[tokio::test(start_paused = true)]
    async fn a_rack_that_never_answers_is_refused_after_30_s_and_redrawn_at_most_six_times_an_hour() {
        assert_eq!(KEEP_ASK_WITHIN, Duration::from_secs(30));
        let (tx, mut rx) = tokio::sync::mpsc::channel(4);
        let ask = |keep: Arc<dyn KeepRacks>, r: PeerId| tokio::spawn(ask_and_tell(keep, r, 7, tx.clone()));
        let hour = Duration::from_secs(LEFT_OUT_FOR);
        let t0 = tokio::time::Instant::now();
        ask(Arc::new(Silent), pid(1));
        let got = tokio::time::timeout(hour, rx.recv()).await.expect("an answer within the hour");
        assert_eq!(got, Some((pid(1), 7, KeepAnswer::Refused)));
        assert_eq!(t0.elapsed(), KEEP_ASK_WITHIN, "30 s on");
        ask(Arc::new(Answers(KeepAnswer::Full)), pid(2));
        assert_eq!(tokio::time::timeout(hour, rx.recv()).await.unwrap(), Some((pid(2), 7, KeepAnswer::Full)));
        // Every rack silent but the one kept: each ask taken as Refused 30
        // s on, the place redrawn, at most 6 such draws an hour.
        let relays12: Vec<PeerId> = (1..=12).map(pid).collect();
        let mut l = Links::home(&relays12, &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(b, KeepAnswer::Kept, 601);
        let mut waiting = vec![(a, 600)];
        let mut draws = Vec::new();
        let mut t = 600;
        while t < 600 + LEFT_OUT_FOR {
            for (r, at) in std::mem::take(&mut waiting) {
                if t >= at + 30 {
                    ask(Arc::new(Silent), r);
                    let (r2, _, answer) = tokio::time::timeout(hour, rx.recv()).await.unwrap().unwrap();
                    assert_eq!((r2, answer), (r, KeepAnswer::Refused));
                    l.answered(r, answer, t);
                } else {
                    waiting.push((r, at));
                }
            }
            let up: BTreeSet<PeerId> = l.plan().into_iter().collect();
            let (_, acts) = l.look(&up, t, t, true);
            for n in added(&acts) {
                assert_ne!(n, b, "never the other kept rack");
                draws.push(t);
            }
            waiting.extend(asked(&acts).into_iter().map(|r| (r, t)));
            t += 10;
        }
        assert_eq!(draws.len(), FULL_DRAWS_AN_HOUR, "{draws:?}");
        assert!(draws.windows(2).all(|w| w[1] >= w[0] + DRAW_AT_MOST_EVERY), "{draws:?}");
        assert_eq!(l.kept_racks(), BTreeSet::from([b]));
    }

    /// An older rack answers Unsupported: kept by this home alone, no
    /// draw. A Refused answer redraws as a Full one does.
    #[test]
    fn an_older_rack_is_kept_and_a_refusal_redrawn() {
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Unsupported);
        assert_eq!(l.kept_racks(), BTreeSet::from([a, b]));
        assert!(l.look(&BTreeSet::from([a, b]), 0, 700, true).1.is_empty(), "no draw");
        let mut l = Links::home(&relays(), &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(a, KeepAnswer::Refused, 601);
        let (_, acts) = l.look(&BTreeSet::from([a, b]), 0, 601, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b].contains(&n));
    }

    /// The old rack of a place (one the daily draw replaces, or one held
    /// after a Full answer) closes once the new one answers Kept, but stays
    /// while the plan holds it for another reason: another place holds it,
    /// or it is a start relay before the start's draw.
    #[test]
    fn an_old_rack_closes_after_kept_unless_held_for_another_reason() {
        let (x, y, z) = (pid(1), pid(2), pid(4));
        let at = |held: PeerId, other: Option<PeerId>, first_done: bool| {
            let mut l = Links::home(&relays(), &[x, y, pid(3)], 0, K);
            let k = l.home.as_mut().unwrap();
            k.first_done = first_done;
            k.plan = vec![(x, 0), (y, 0), (z, 0)];
            k.places[0].held = Some(held);
            k.places[0].asking = Some((z, 0));
            k.places[1].kept = other.map(|o| (o, 0));
            let (_, acts) = l.answered(z, KeepAnswer::Kept, 700);
            released(&acts)
        };
        assert_eq!(at(x, Some(y), true), vec![x], "closes after Kept");
        let mut l = Links::home(&relays(), &[x, y, pid(3)], 0, K);
        {
            let k = l.home.as_mut().unwrap();
            k.first_done = true;
            k.plan = vec![(x, 0), (z, 0)];
            k.places[0].held = Some(x);
            k.places[0].asking = Some((z, 0));
            k.places[1].drawn = Some((x, 0));
        }
        assert!(released(&l.answered(z, KeepAnswer::Kept, 700).1).is_empty(), "another place holds it");
        assert!(at(x, None, false).is_empty(), "a start relay before the start's draw");
    }

    /// A draw leaves out a relay lost, never up or answering Full within
    /// the hour while another is left, and takes it again an hour on.
    #[test]
    fn a_draw_leaves_out_relays_lost_within_the_hour() {
        let mut after = BTreeSet::new();
        for rand in 0..32 {
            let mut l = Links::home(&[pid(1), pid(2), pid(3)], &[], 0, K);
            l.home.as_mut().unwrap().left_out = vec![(pid(1), 100), (pid(2), 3000)];
            l.look(&set(&[]), rand, 3699, false);
            let k = l.home.as_mut().unwrap();
            assert!(k.draw(0, rand, 3699, &mut Vec::new()));
            assert_eq!(k.places[0].drawn.map(|(r, _)| r), Some(pid(3)), "within the hour");
            let mut l = Links::home(&[pid(1), pid(2), pid(3)], &[], 0, K);
            l.home.as_mut().unwrap().left_out = vec![(pid(1), 100), (pid(2), 3000)];
            l.look(&set(&[]), rand, 3700, false);
            let k = l.home.as_mut().unwrap();
            k.draw(0, rand, 3700, &mut Vec::new());
            after.extend(k.places[0].drawn.map(|(r, _)| r));
        }
        assert_eq!(after, BTreeSet::from([pid(1), pid(3)]), "an hour on, relay 1 again");
    }

    /// Tor down for an hour: none drawn, the plan never past 3; Tor back,
    /// the places' wait starts again, then one drawn a place.
    #[test]
    fn with_tor_down_no_relay_is_drawn() {
        let mut l = Links::home(&relays(), &[pid(1), pid(2), pid(3)], 0, K);
        for t in (0..=3600).step_by(120) {
            let (_, acts) = l.look(&set(&[]), t, t, false);
            assert!(added(&acts).is_empty(), "drew at {t}: {acts:?}");
            assert!(l.plan().len() <= PLAN_RELAYS);
        }
        assert!(added(&l.look(&set(&[]), 1, 3700, true).1).is_empty(), "the wait starts again");
        let (_, acts) = l.look(&set(&[]), 1, 3900, true);
        assert_eq!(added(&acts).len(), 1, "{acts:?}");
        assert_eq!(l.plan().len(), PLAN_RELAYS);
    }

    /// A fake chain: running or not, its racks, and when each peer's chain
    /// gossip stream opened.
    struct Chain(bool, BTreeSet<PeerId>, BTreeMap<PeerId, u64>);

    impl ChainRoles for Chain {
        fn running(&self) -> bool {
            self.0
        }
        fn is_rack(&self, peer: &PeerId) -> bool {
            self.1.contains(peer)
        }
        fn opened(&self, peer: &PeerId) -> Option<u64> {
            self.2.get(peer).copied()
        }
    }

    /// While the chain runs, each place's rack that isn't a rack 30 s after
    /// its chain gossip stream opened is let go and one more drawn for its
    /// place; one that subscribed by 29 s, or with the chain off, stays.
    #[test]
    fn a_kept_relay_that_is_no_rack_in_30_s_counts_as_lost() {
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
        let opened = BTreeMap::from([(a, 700), (b, 700)]);
        let off = Chain(false, BTreeSet::new(), opened.clone());
        assert_eq!(l.rack_rule(&off, 2000), (vec![], vec![]), "the chain off");
        let one_rack = Chain(true, BTreeSet::from([b]), opened.clone());
        assert_eq!(l.rack_rule(&one_rack, 729), (vec![], vec![]), "29 s");
        let (_, acts) = l.rack_rule(&one_rack, 730);
        assert_eq!(released(&acts), vec![a]);
        assert_eq!(l.kept_racks(), BTreeSet::from([b]), "the rack stays");
        let (_, acts) = l.look(&BTreeSet::from([a, b]), 3, 730, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert!(![a, b].contains(&n));
    }

    /// A list with no other rack: once every relay but the rack kept in the
    /// other place was let go by the rack rule within the hour, the last
    /// one kept stays; an hour on, the rule lets go again.
    #[test]
    fn with_no_rack_in_the_list_the_relay_kept_stays() {
        let four = [pid(1), pid(2), pid(3), pid(4)];
        let mut l = Links::home(&four, &[pid(1), pid(2), pid(3)], 0, K);
        let (_, acts) = l.look(&BTreeSet::from(four), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        l.answered(a, KeepAnswer::Kept, 600);
        l.answered(b, KeepAnswer::Kept, 600);
        // b the one rack; each other relay in a's place let go in turn.
        let roles = |t: u64| Chain(true, BTreeSet::from([b]), four.iter().map(|r| (*r, t)).collect());
        let mut t = 600;
        let mut dropped = Vec::new();
        loop {
            let kept_here = *l.kept_racks().iter().find(|r| **r != b).expect("a kept beside b");
            let (_, acts) = l.rack_rule(&roles(t), t + RACK_WITHIN);
            if released(&acts).is_empty() {
                break;
            }
            dropped.push(kept_here);
            t += RACK_WITHIN + DRAW_AT_MOST_EVERY;
            let (_, acts) = l.look(&BTreeSet::from(four), 1, t, true);
            assert_eq!(added(&acts).len(), 1, "{acts:?}");
            let (_, acts) = l.look(&BTreeSet::from(four), 0, t, true);
            for r in asked(&acts) {
                l.answered(r, KeepAnswer::Kept, t);
            }
            assert!(dropped.len() < 4, "{dropped:?}");
        }
        assert_eq!(dropped.len(), 2, "every relay but b and the last let go: {dropped:?}");
        let last = *l.kept_racks().iter().find(|r| **r != b).unwrap();
        assert!(!dropped.contains(&last));
        let (_, acts) = l.rack_rule(&roles(t), 600 + RACK_WITHIN + LEFT_OUT_FOR);
        assert_eq!(released(&acts), vec![last], "an hour on");
    }

    /// The racks kept, published: one change at each keep (none at an
    /// ask), none while they stay put, one at a loss, and after a redraw
    /// the lost rack's slot with the new rack and when it answered; the
    /// daily replacement likewise, once the new rack answers.
    #[test]
    fn the_racks_kept_change_once_per_change() {
        let mut l = Links::home(&relays(), &[pid(1), pid(2), pid(3)], 0, K);
        let mut w = KeptWatch::default();
        assert_eq!(w.changed(l.kept_now()), None, "none kept, nothing to tell");
        let (_, acts) = l.look(&set(&[1, 2, 3]), 0, 600, true);
        let [a, b] = asked(&acts)[..] else { panic!("{acts:?}") };
        assert_eq!(w.changed(l.kept_now()), None, "asked, not kept");
        l.answered(a, KeepAnswer::Kept, 601);
        let now = w.changed(l.kept_now()).expect("a kept");
        let [(sa, ra, 601)] = now[..] else { panic!("{now:?}") };
        assert_eq!(ra, a);
        l.answered(b, KeepAnswer::Kept, 602);
        let now = w.changed(l.kept_now()).expect("b kept");
        let sb = 1 - sa;
        assert_eq!(now, sorted(vec![(sa, a, 601), (sb, b, 602)]), "two slots");
        assert_eq!(w.changed(l.kept_now()), None);
        l.look(&BTreeSet::from([a, b]), 0, 700, true);
        assert_eq!(w.changed(l.kept_now()), None, "no change, no event");
        // a lost: one event; one more drawn, asked, kept in a's slot.
        let (_, acts) = l.look(&BTreeSet::from([b]), 5, 710, true);
        assert_eq!(w.changed(l.kept_now()), Some(vec![(sb, b, 602)]));
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert_eq!(asked(&l.look(&BTreeSet::from([b, n]), 0, 720, true).1), vec![n]);
        assert_eq!(w.changed(l.kept_now()), None, "asked, not kept");
        l.answered(n, KeepAnswer::Kept, 721);
        let want = sorted(vec![(sa, n, 721), (sb, b, 602)]);
        assert_eq!(w.changed(l.kept_now()), Some(want), "a's slot, another rack");
        // b's daily replacement: kept until the new one answers, then in
        // b's slot.
        let day = address_book::DAY;
        let (_, acts) = l.look(&BTreeSet::from([b, n]), 3, 602 + day, true);
        let [m] = added(&acts)[..] else { panic!("{acts:?}") };
        assert_eq!(asked(&l.look(&BTreeSet::from([b, n, m]), 0, 612 + day, true).1), vec![m]);
        assert_eq!(w.changed(l.kept_now()), None, "kept until the new one answers");
        l.answered(m, KeepAnswer::Kept, 613 + day);
        let want = sorted(vec![(sa, n, 721), (sb, m, 613 + day)]);
        assert_eq!(w.changed(l.kept_now()), Some(want), "b's slot, the new rack");
    }

    fn sorted(mut v: KeptNow) -> KeptNow {
        v.sort();
        v
    }

    /// When kept, in unix seconds: the book's monotonic time set against the
    /// clock's now.
    #[test]
    fn the_racks_kept_carry_when_they_were_kept() {
        let r = pid(1);
        let k = kept_racks_at(&[(0, r, 40)], 100, 1_800_000_000);
        assert_eq!(k, KeptRacks { racks: vec![KeptRack { peer: r, kept_at_unix: 1_800_000_000 - 60, slot: 0 }] });
        assert_eq!(kept_racks_at(&[], 100, 1_800_000_000), KeptRacks::default());
    }

    /// The racks connected while the chain runs: a change is logged once,
    /// none at first or after some; one back with the seconds with none;
    /// nothing while the count stays put or the chain is off.
    #[test]
    fn the_racks_connected_are_logged_once_per_change() {
        let mut c = RackCount::default();
        assert_eq!(c.see(false, 0, 0), None, "the chain off");
        assert_eq!(c.see(true, 2, 10), None, "racks at the first look");
        assert_eq!(c.see(true, 1, 20), None);
        assert_eq!(c.see(true, 0, 30), Some(RackChange::NoneConnected));
        assert_eq!(c.see(true, 0, 40), None, "once");
        assert_eq!(c.see(true, 3, 95), Some(RackChange::Back { racks: 3, after_s: 65 }));
        assert_eq!(c.see(true, 2, 100), None);
        let mut first = RackCount::default();
        assert_eq!(first.see(true, 0, 5), Some(RackChange::NoneConnected), "none at the first look");
    }

    /// A day after it was kept a place's rack is drawn again: one more added,
    /// asked once up, and kept in its place once it answers Kept, the old
    /// one let go; one place at a time, the other kept throughout. One
    /// never up in five minutes is let go and another drawn.
    #[test]
    fn a_places_rack_is_drawn_again_a_day_on_one_place_at_a_time() {
        let day = address_book::DAY;
        let (mut l, a, b) = two_asked(&relays(), KeepAnswer::Kept);
        let up = BTreeSet::from([a, b]);
        assert!(l.look(&up, 0, 601 + day - 1, true).1.is_empty());
        let (_, acts) = l.look(&up, 3, 601 + day, true);
        let [n] = added(&acts)[..] else { panic!("{acts:?}") };
        assert_eq!(l.kept_racks(), BTreeSet::from([a, b]), "both kept until the new one answers");
        assert!(added(&l.look(&up, 4, 601 + day + 120, true).1).is_empty(), "one place at a time");
        // Never up in five minutes: let go, another drawn.
        let (_, acts) = l.look(&up, 4, 601 + day + 300, true);
        assert_eq!(released(&acts), vec![n]);
        let [m] = added(&acts)[..] else { panic!("{acts:?}") };
        let up3 = BTreeSet::from([a, b, m]);
        let (_, acts) = l.look(&up3, 0, 601 + day + 310, true);
        assert_eq!(asked(&acts), vec![m]);
        let (_, acts) = l.answered(m, KeepAnswer::Kept, 601 + day + 311);
        let [old] = released(&acts)[..] else { panic!("{acts:?}") };
        assert!([a, b].contains(&old));
        assert_eq!(l.kept_racks().len(), 2);
        assert!(l.kept_racks().contains(&m));
    }

    /// The start's relays: 3 drawn at random, all of fewer.
    #[test]
    fn the_start_draws_three_relays() {
        let all = relays();
        let a = start_relays(&all, 1, PLAN_RELAYS);
        assert_eq!(a.len(), 3);
        assert_eq!(a.iter().collect::<BTreeSet<_>>().len(), 3, "distinct");
        assert_ne!(a, start_relays(&all, 2, PLAN_RELAYS), "drawn");
        assert_eq!(start_relays(&all[..2], 1, PLAN_RELAYS).len(), 2);
    }

    /// A record of a release relay this host dials is not learned, unless
    /// the holder added the relay; any other is.
    #[test]
    fn no_record_of_a_release_relay_is_learned() {
        let b = BookShell::open(Cfg::home(Rule::Teller), dir("relays"), T);
        b.set_relays(set(&[3]));
        let Event::Learned { record, source, via } = learned(3) else { unreachable!() };
        b.learned(record.clone(), source, via, T);
        assert!(b.snapshot().entries.is_empty(), "a relay's record");
        // Another peer's, told by a relay: in New's source buckets, never
        // in the inbound bucket's slot that peer 3's may hash to.
        let Event::Learned { record: other, .. } = learned(4) else { unreachable!() };
        b.learned(other, peer(9), Via::Relay, T);
        assert!(b.snapshot().entries.contains_key(&peer(4)));
        b.step(Event::Added { peer: peer(3), addr: record.addrs[0].clone() }, T);
        b.learned(record, source, via, T);
        assert!(b.snapshot().entries.contains_key(&peer(3)), "the holder added it");
    }

    /// The holder's list at a start: a peer no longer listed or listed at
    /// another address removed, a new one added, one unchanged left.
    #[test]
    fn the_holders_list_is_the_books_added_peers() {
        let cfg = Cfg::home(Rule::Teller);
        let mut b = Book::new(&cfg, [0; 32]);
        for e in [
            Event::Added { peer: peer(1), addr: "a1".into() },
            Event::Added { peer: peer(2), addr: "a2".into() },
            Event::Added { peer: peer(3), addr: "a3".into() },
        ] {
            b = address_book::step(&cfg, b, e, Now::both(T)).0;
        }
        let holder = vec![(pid(1), "a1".to_string()), (pid(2), "b2".to_string()), (pid(4), "a4".to_string())];
        assert_eq!(
            holder_events(&b, &holder),
            vec![
                Event::Removed { peer: peer(2) },
                Event::Removed { peer: peer(3) },
                Event::Added { peer: peer(2), addr: "b2".into() },
                Event::Added { peer: peer(4), addr: "a4".into() },
            ]
        );
        for e in holder_events(&b, &holder) {
            b = address_book::step(&cfg, b, e, Now::both(T)).0;
        }
        assert!(holder_events(&b, &holder).is_empty());
    }

    /// A changed book is saved at most once a minute: at once only when
    /// asked to (at stop).
    #[test]
    fn a_changed_book_is_saved_at_most_once_a_minute() {
        let path = dir("due");
        let b = BookShell::open(Cfg::relay_first_hand(Rule::Teller), path.clone(), T);
        b.save_if_due();
        assert!(!path.exists(), "not a minute yet");
        b.save();
        assert!(path.exists());
    }
}
