//! The release check (`docs/releases-feed.md`): `validator run`'s
//! [`UpdateChecker`], and `validator update check`.
//!
//! The checker reads 6529's signed release list and tells the holder when
//! a newer release is out. **It installs nothing itself.** With automatic
//! updates on, the node downloads the release ([`crate::autodl`]) and the
//! separate updater installs it ([`crate::updater`]); otherwise the holder
//! installs it when it suits them, with Update now or by hand.
//!
//! - **Fetching.** Once shortly after start (15 to 75 seconds, so Tor can
//!   connect), then once an hour at a random minute of the hour
//!   ([`next_hour_slot`]); after a failure, again within 5 to 15 minutes, up
//!   to three times, then hourly. Through node-outbound's fetcher, so a home
//!   validator fetches through Tor (`tor.fetches`) and fails closed without
//!   it; a rack fetches directly. A generic User-Agent; two requests, the
//!   list and its signature.
//! - **Trust.** The signature and the post-quantum co-signature inside the
//!   list, with the keys built into this release ([`releases::TRUSTED`]),
//!   are the only things trusted: never the host or its TLS certificate. A
//!   list without a co-signature that verifies is refused like any list
//!   that doesn't verify; from a peer it is ignored, never counted against
//!   the peer, as releases before this one pass such lists on. The list's
//!   sequence never goes backwards: the newest list verified is kept in
//!   `<data>/update/` and a lower sequence is refused, from 6529.io or from
//!   a peer.
//! - **Keeping it.** The list and its signature are one file,
//!   [`HELD_FILE`] (the gossip envelope, [`releases::envelope`]), replaced
//!   in one step (temporary file, flush, rename): after a crash or a power
//!   cut it holds the last list kept or the new one, whole, so the floor
//!   survives (B108; rc.6 kept two files, which a crash between their writes
//!   left mismatched, and the floor went with them). A save that fails keeps
//!   the file as it was and shows the error; the newer list is still held
//!   and shown, and saved again at the next check. rc.6's two files are read
//!   once, kept as the one file, and removed.
//! - **Between validators.** A list this node verifies with a higher
//!   sequence than it held is passed on on the gossip topic `releases`, so
//!   validators that cannot reach 6529.io hear of a release within minutes.
//!   A peer's list is checked the same way before it is kept or forwarded
//!   ([`UpdateChecker::offer`]), at most [`OFFERS_PER_PEER_PER_HOUR`] per
//!   peer. A node also passes its list on once after start, and when a peer
//!   sends an older one.
//! - **Failure.** An unreachable list, a bad signature or an older sequence
//!   leaves the held list as it was and sets [`UpdateView::error`]: "Couldn't
//!   check for updates", quietly. It never raises an alert.
//! - **Release notes** ([`crate::notes`]): after each check that holds a
//!   list, and after a newer list from a peer, the full notes of the
//!   releases offered to this build, fetched the same way and checked
//!   against the list; and What's new once after an update
//!   ([`UpdateView::whats_new`]).

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
pub(crate) mod appimage;

use crate::cli::Parsed;
use crate::common::{self, Fail, Res};
use crate::download::Downloader;
use crate::notes::{whats_new, Notes};
use compare::transport::{Fetcher, Method, Request, GENERIC_USER_AGENT};
use node_api::install::Install;
use node_api::ports::{Network, PeerRef, ReleaseFeed, TopicKind, Updates, Verdict};
use node_api::status::{ReleasesView, UpdateFile, UpdateView, Verdict as UpdateVerdict};
use node_api::Clock;
use releases::{assess, Build, Error as FeedError, Held};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Lists a peer may send in an hour before the rest are ignored unread.
pub const OFFERS_PER_PEER_PER_HOUR: u32 = 6;
/// Peers whose rate is remembered, at most.
const RATE_PEERS: usize = 4096;
/// The time one fetch may take, redirects included.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(60);
/// The shortest time between two of this node's own publications of the
/// list (a newer list it fetched is passed on at once).
const REPUBLISH_EVERY: Duration = Duration::from_secs(10 * 60);
/// Tries at passing the list on after start, a minute apart, while no peer
/// takes it.
const START_PUBLISH_TRIES: u32 = 30;
/// Where the list came from: the node fetched it.
pub const FROM_6529: &str = "6529.io";
/// Where the list came from: a peer passed it on.
pub const FROM_PEERS: &str = "peers";
/// The held list in `<data>/update/`: the list and its signature as one
/// envelope ([`releases::envelope`]), replaced in one step.
pub const HELD_FILE: &str = "releases.envelope";
/// rc.6 and earlier kept the list and its signature as two files.
const LEGACY_FILES: [&str; 2] = ["releases.json", "releases.json.sig"];

/// How a file is kept: `node::store::write_durably` (a test fails it at
/// each step).
pub type Save = dyn Fn(&std::path::Path, &str, &[u8]) -> std::io::Result<()> + Send + Sync;

/// What the checker is built from.
pub struct Params {
    /// The fetcher: node-outbound's, over the node's route policy.
    pub fetcher: Box<dyn Fetcher + Send + Sync>,
    /// `[update] url`.
    pub url: String,
    /// `<data>/update`.
    pub dir: PathBuf,
    /// The keys a list must be signed and co-signed with
    /// ([`releases::TRUSTED`]).
    pub trust: releases::Trust<'static>,
    /// The software ID of a release build; `None` for a development build.
    pub software_id: Option<[u8; 32]>,
    /// The version compiled in.
    pub version: String,
    /// Protocol time, for the view's times.
    pub clock: Arc<dyn Clock>,
    /// Mainnet: deadlines apply. A test network reads no Ethereum.
    pub mainnet: bool,
    /// `[update] check`.
    pub check: bool,
    /// `[update] auto`: newer releases download by themselves, for the
    /// updater to install ([`crate::autodl`]).
    pub auto: bool,
}

/// The checker's state behind its lock.
#[derive(Default)]
struct State {
    held: Option<Held>,
    /// A verified list kept on disk ahead of our clock. It still sets
    /// the floor. Only one of this and held can be present.
    ahead: Option<Held>,
    source: Option<&'static str>,
    received_unix: Option<u64>,
    checked_unix: Option<u64>,
    attempted_unix: Option<u64>,
    /// Wall-clock Unix seconds of the next scheduled fetch.
    next_wall: Option<u64>,
    error: Option<String>,
    /// The first disagreement at this sequence. Repeated offers from
    /// peers keep the warning visible without filling the log.
    warning: Option<String>,
    /// Why the held list is not on disk as held: its save failed, or the
    /// file there could not be read. Shown before `error`; cleared once the
    /// held list is saved.
    save_error: Option<String>,
    failures: u32,
    view: UpdateView,
    rates: HashMap<String, (Instant, u32)>,
    publish_due: Option<Instant>,
    publish_tries: u32,
    last_publish: Option<Instant>,
    /// What's new ([`crate::notes::whats_new`]), as kept.
    whats_new: whats_new::Record,
    /// No record was kept and a list was held when the checker started: a
    /// release before 0.1.0-rc.13 ran here.
    ran_before: bool,
    /// A record is kept. With none and no list held (a fresh install), an
    /// empty one is kept as the checker starts, from any of the validator's
    /// commands, so a list saved before the first run's scheduler starts,
    /// or one `validator update check` fetched, isn't taken for a release
    /// that ran here before.
    record_kept: bool,
    /// The record kept is a later release's (this one runs after Go back):
    /// no card, and the file stays as it is.
    record_frozen: bool,
}

/// The release check of a running node: [`Updates`] for the node and
/// [`ReleaseFeed`] for the network.
pub struct UpdateChecker {
    p: Params,
    save: Box<Save>,
    on: AtomicBool,
    state: Mutex<State>,
    fetching: Mutex<()>,
    net: Mutex<Option<Arc<dyn Network>>>,
    /// "Update now" ([`crate::download`]), for an install that can take a
    /// release from the page (`node_api::install`).
    dl: Option<Arc<Downloader>>,
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    image: Option<appimage::Image>,
    /// The releases' full notes, kept in `<data>/update/notes/`.
    notes: Notes,
    /// A round of notes fetches is due: after a check that holds a list,
    /// and after a newer list from a peer.
    notes_due: AtomicBool,
    /// The running node ([`UpdateChecker::spawn`]): only it keeps What's
    /// new, so `validator update check` changes nothing of it.
    running: AtomicBool,
    /// `[update] auto`.
    auto: AtomicBool,
    /// When the node downloads by itself ([`crate::autodl::FILE`]).
    auto_kept: Mutex<crate::autodl::Kept>,
    /// How long this validator has run without seeing the updater run.
    updater_quiet: Mutex<crate::autodl::Quiet>,
    /// Windows' way back is downloading.
    way_back_running: Arc<AtomicBool>,
    /// This run of the node started the way back's download.
    way_back_here: AtomicBool,
    /// The running download is the automatic one (not Update now's).
    auto_dl: AtomicBool,
    /// The last pass of automatic updates ([`AUTO_EVERY`]).
    auto_at: Mutex<Option<Instant>>,
    /// The updater's two files as last read, with when and the files'
    /// stamps ([`UpdateChecker::updater_files`]).
    updater_seen: Mutex<Option<(Instant, UpdaterStamp, crate::autodl::Updater)>>,
    /// Where the updater's files are, when not where the system keeps them
    /// ([`node_api::install::updater_dir_here`]): a test's folder.
    updater_dir: Option<PathBuf>,
    /// When this run started (Unix seconds, wall clock): the checker is
    /// made at the start of `validator run`, after the holder's Stop wait.
    /// A failure the updater recorded for this release before then isn't
    /// shown once the run has answered for the updater's 2 minutes
    /// ([`crate::autodl::outdated_failure`]).
    started_unix: u64,
    /// Whether the chain stopped as this release is too old to follow it
    /// ([`UpdateChecker::set_release_too_old`]).
    release_too_old: Mutex<Option<node::ReleaseTooOld>>,
}

/// Automatic updates' pass runs at most this often: its decisions (a
/// download's start, a retry, the way back) keep for that long.
const AUTO_EVERY: Duration = Duration::from_secs(30);

/// The updater's two files, `(modified, length)` each, `None` when missing:
/// read again only when one changed, or after [`AUTO_EVERY`].
type UpdaterStamp = [Option<(SystemTime, u64)>; 2];

fn wall_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A uniformly random number below `n` from the OS (0 when it fails).
fn random_below(n: u64) -> u64 {
    let mut b = [0u8; 8];
    if n == 0 || getrandom::getrandom(&mut b).is_err() {
        return 0;
    }
    u64::from_le_bytes(b) % n
}

/// The next check: a random second of the next clock hour, so each hour
/// sees one check at a minute nobody can predict.
pub fn next_hour_slot(now: u64, pick: u64) -> u64 {
    (now / 3600 + 1) * 3600 + pick % 3600
}

/// The first release that reads `[update] auto`.
pub const FIRST_AUTO: &str = "0.1.0-rc.14";

/// Why Go back to `to` waits, when it does: automatic updates are off, so
/// config.toml holds `[update] auto = false` (written only when off), and
/// `to` is older than [`FIRST_AUTO`], whose config refuses a key it doesn't
/// know. Turned on again, the line goes and Go back is allowed.
pub fn go_back_blocked(to: &str, auto_on: bool) -> Option<String> {
    let older = releases::Version::parse(to)
        .ok()
        .zip(releases::Version::parse(FIRST_AUTO).ok())
        .is_some_and(|(t, first)| t < first);
    (!auto_on && older).then(|| {
        format!(
            "Turn on Settings › About › Install updates automatically first. {to} doesn't read that setting, so it \
             wouldn't start."
        )
    })
}

/// Whether the app may go back to a release, and whether Update now may
/// install one, by the signed list held: the releases crate's rules, which
/// the updater and the desktop app apply too.
pub use releases::{may_go_back, may_install};

/// The release check's fetcher, for the list, its notes and the files. A
/// test-feed build also fetches its local feed over plain http
/// (`releases::local_feed`); a release build fetches https only.
#[cfg(feature = "test-feed")]
pub fn feed_fetcher(f: node_outbound::OutboundFetcher) -> node_outbound::OutboundFetcher {
    f.with_plain_http(releases::local_feed)
}

/// The release check's fetcher: https only, as every fetch.
#[cfg(not(feature = "test-feed"))]
pub fn feed_fetcher(f: node_outbound::OutboundFetcher) -> node_outbound::OutboundFetcher {
    f
}

/// A test-feed build says when its list comes from a local feed, in the
/// words that packaging/scripts/no_test_feed.py looks for.
#[cfg(feature = "test-feed")]
pub fn say_local_feed(url: &str) {
    if releases::local_feed(url) {
        tracing::warn!("{}: the release list and its files come from {url}", releases::LOCAL_FEED_MARK);
    }
}

/// A release build has no local feed.
#[cfg(not(feature = "test-feed"))]
pub fn say_local_feed(_url: &str) {}

/// The fetch's failure in plain words.
fn fetch_words(e: &compare::transport::FetchError) -> String {
    use compare::transport::FetchError as E;
    match e {
        E::Status(s) => format!("the release list could not be fetched (HTTP {s})"),
        // A site that is not serving the list yet answers with a page.
        E::TooLarge { .. } => "the answer was not a release list (it was over 56 KiB)".into(),
        other => format!("the release list could not be reached ({other})"),
    }
}

/// A failed save in plain words.
fn save_words(dir: &std::path::Path, e: &std::io::Error) -> String {
    format!(
        "the newest release list could not be saved in {} ({e}); after a restart this validator holds the one \
         saved before",
        dir.display()
    )
}

/// A refused list in plain words.
fn feed_words(e: &FeedError) -> String {
    match e {
        FeedError::BadSignature => "the release list's signature is not 6529's".into(),
        FeedError::UnknownKey(_) => "the release list is signed by a key this release does not know".into(),
        FeedError::Format(n) => format!("the release list is in a newer format ({n}) than this release reads"),
        FeedError::NoCoSignature => {
            "6529's release list carries no post-quantum co-signature, which this release requires".into()
        }
        FeedError::BadCoSignature(_) => {
            "6529's release list has a post-quantum co-signature that doesn't verify".into()
        }
        FeedError::UnknownCoSignatureKey => {
            "6529's release list has a post-quantum co-signature by a key this release doesn't know".into()
        }
        FeedError::MalformedCoSignature(why) => {
            format!("6529's release list has a post-quantum co-signature that can't be read ({why})")
        }
        other => format!("the release list is not valid: {other}"),
    }
}

impl UpdateChecker {
    /// A checker over `p`, holding the list kept in `p.dir` if it still
    /// verifies.
    pub fn new(p: Params) -> Self {
        Self::with_save(
            p,
            Box::new(|dir: &std::path::Path, name: &str, bytes: &[u8]| node::store::write_durably(dir, name, bytes)),
        )
    }

    /// [`UpdateChecker::new`], keeping files with `save`.
    pub fn with_save(p: Params, save: Box<Save>) -> Self {
        let on = AtomicBool::new(p.check);
        let notes = Notes::new(&p.dir);
        let (p_auto, p_dir) = (p.auto, p.dir.clone());
        let c = UpdateChecker {
            p,
            save,
            on,
            state: Mutex::default(),
            fetching: Mutex::new(()),
            net: Mutex::new(None),
            dl: None,
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            image: None,
            notes,
            notes_due: AtomicBool::new(false),
            running: AtomicBool::new(false),
            auto: AtomicBool::new(p_auto),
            auto_kept: Mutex::new(crate::autodl::Kept::read(&p_dir)),
            updater_quiet: Mutex::default(),
            way_back_running: Arc::new(AtomicBool::new(false)),
            release_too_old: Mutex::new(None),
            way_back_here: AtomicBool::new(false),
            auto_dl: AtomicBool::new(false),
            auto_at: Mutex::new(None),
            updater_seen: Mutex::new(None),
            updater_dir: None,
            started_unix: wall_now(),
        };
        {
            let mut st = c.lock();
            c.load(&mut st);
            match std::fs::read(c.p.dir.join(whats_new::FILE)) {
                Ok(bytes) => {
                    st.record_kept = true;
                    match whats_new::kept(&bytes) {
                        whats_new::Kept::Record(r) => st.whats_new = r,
                        whats_new::Kept::Later => {
                            tracing::info!(
                                "What's new: the record kept here is a later release's; it is left as it is"
                            );
                            st.record_frozen = true;
                        }
                        whats_new::Kept::Damaged => {
                            tracing::info!("What's new: the record kept here can't be read; it starts again empty");
                        }
                    }
                }
                Err(_) if st.held.is_none() => {
                    let empty = whats_new::bytes(&whats_new::Record::default());
                    match (c.save)(&c.p.dir, whats_new::FILE, &empty) {
                        Ok(()) => st.record_kept = true,
                        Err(e) => tracing::debug!("What's new could not be kept in {}: {e}", c.p.dir.display()),
                    }
                }
                Err(_) => st.ran_before = true,
            }
            c.recompute(&mut st);
        }
        c
    }

    fn installable(&self, feed: &releases::Feed, version: &str) -> bool {
        let now = self.p.clock.now();
        let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
        self.p.trust.allows_release(version)
            && releases::assess::fresh_for_install(feed, now)
            && may_install(feed, version)
            && releases::meets_chain_floor(version, day)
    }

    /// "Update now" for `install` (`node_api::install`): files fetched
    /// with `fetcher` (its timeout [`crate::download::ATTEMPT_TIMEOUT`])
    /// and kept in `dir` (`run/update/`). A checked file kept there is kept
    /// while it is still the newest release's, and so is a part of it to
    /// resume.
    pub fn with_downloader(mut self, install: Install, dir: PathBuf, fetcher: Box<dyn Fetcher + Send + Sync>) -> Self {
        let newest = {
            let mut st = self.lock();
            self.recompute(&mut st);
            let v = &st.view;
            // Only a release Update now may install keeps its checked file.
            let installable =
                st.held.as_ref().zip(v.latest.as_deref()).is_some_and(|(h, l)| self.installable(&h.feed, l));
            (v.newer && installable).then(|| v.latest.clone().zip(install.pick(&v.files).cloned())).flatten()
        };
        let newest = newest.as_ref().map(|(ver, f)| (ver.as_str(), f.name.as_str(), f.size, f.sha256.as_str()));
        self.dl = Some(Arc::new(Downloader::new(fetcher, dir, install, self.p.clock.clone(), newest)));
        {
            let mut st = self.lock();
            self.recompute(&mut st);
        }
        self
    }

    /// The list kept in `p.dir`: [`HELD_FILE`] if it verifies, or rc.6's
    /// two files if they verify with a higher sequence (then kept as
    /// [`HELD_FILE`], and the two removed once it is saved). A file that is
    /// there but can't be read or doesn't verify is the view's error, not a
    /// silent loss of the floor.
    fn load(&self, st: &mut State) {
        let dir = &self.p.dir;
        let modified = |name: &str| {
            std::fs::metadata(dir.join(name))
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
        };
        // What an interrupted save left: temporary files, never read. Only
        // old ones: `validator update check` reads this folder while the
        // node may be saving in it.
        if let Ok(rd) = std::fs::read_dir(dir) {
            let hour_ago = SystemTime::now().checked_sub(Duration::from_secs(3600));
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().into_owned();
                let old = e.metadata().and_then(|m| m.modified()).ok().zip(hour_ago).is_some_and(|(m, h)| m < h);
                let ours = n.starts_with(".releases.") || n.starts_with(&format!(".{}.", whats_new::FILE));
                if ours && old && e.path().is_file() {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
        let envelope = match std::fs::read(dir.join(HELD_FILE)) {
            Ok(bytes) => match releases::envelope::decode(&bytes).and_then(|(j, s)| Held::verify(j, s, self.p.trust)) {
                Ok(h) => Some(h),
                // A list kept by a release before this one, without the
                // co-signature this release requires: not held, as a list
                // that doesn't verify. The first check, 15 to 75 seconds
                // after start, or a peer brings one that has it.
                Err(e) if e.is_co_signature() => {
                    let words = format!(
                        "the release list kept in {} can't be used: {}; this validator holds none until a list \
                         with a co-signature that verifies comes from 6529.io or a peer",
                        dir.display(),
                        feed_words(&e)
                    );
                    tracing::info!("{words}");
                    st.save_error = Some(words);
                    None
                }
                Err(e) => {
                    st.save_error = Some(format!(
                        "the release list kept in {} could not be read ({}); the next check replaces it",
                        dir.display(),
                        feed_words(&e)
                    ));
                    None
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                st.save_error = Some(format!("the release list kept in {} could not be read: {e}", dir.display()));
                None
            }
        };
        let legacy_present = LEGACY_FILES.iter().any(|n| dir.join(n).exists());
        let legacy = std::fs::read(dir.join(LEGACY_FILES[0]))
            .ok()
            .zip(std::fs::read(dir.join(LEGACY_FILES[1])).ok())
            .and_then(|(j, s)| Held::verify(&j, &s, self.p.trust).ok());
        if legacy_present && legacy.is_none() {
            // rc.6's two files: one missing (caught between their two
            // writes), or a list that doesn't verify, as every list rc.6
            // kept has no co-signature. Nothing in them is kept.
            tracing::info!(
                "the release list rc.6 kept in {} is not used: a file is missing, or it does not verify (lists \
                 from then carry no post-quantum co-signature)",
                dir.display()
            );
        }
        let (held, from_legacy) = match (envelope, legacy) {
            (Some(e), Some(l)) if l.feed.sequence > e.feed.sequence => (Some(l), true),
            (Some(e), _) => (Some(e), false),
            (None, Some(l)) => (Some(l), true),
            (None, None) => (None, false),
        };
        let Some(h) = held else {
            if legacy_present {
                self.remove_legacy();
            }
            return;
        };
        st.received_unix = modified(if from_legacy { LEGACY_FILES[0] } else { HELD_FILE });
        st.source = Some(FROM_6529);
        if from_legacy {
            match (self.save)(dir, HELD_FILE, &h.envelope()) {
                Ok(()) => {
                    self.remove_legacy();
                    st.save_error = None;
                }
                Err(e) => st.save_error = Some(save_words(dir, &e)),
            }
        } else if legacy_present {
            self.remove_legacy();
        }
        if releases::assess::published_by(&h.feed, self.p.clock.now()) {
            rule_starts_said(&h);
            content_said(&h);
            st.held = Some(h);
        } else {
            st.ahead = Some(h);
        }
    }

    /// rc.6's two files, once [`HELD_FILE`] holds a list at least as new.
    fn remove_legacy(&self) {
        for n in LEGACY_FILES {
            match std::fs::remove_file(self.p.dir.join(n)) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::debug!("{}: {e}", self.p.dir.join(n).display()),
            }
        }
    }

    /// Keeps the held list as [`HELD_FILE`]; the view's error says so when
    /// that fails, and the file stays as it was.
    fn save_held(&self, st: &mut State) {
        let Some(h) = &st.held else { return };
        match (self.save)(&self.p.dir, HELD_FILE, &h.envelope()) {
            Ok(()) => st.save_error = None,
            Err(e) => {
                let words = save_words(&self.p.dir, &e);
                tracing::warn!("{words}");
                st.save_error = Some(words);
            }
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        // The chain, gossip and installer all read held through this lock.
        // They can use the saved list as soon as the clock catches up.
        if let Some(h) = &st.ahead {
            if releases::assess::published_by(&h.feed, self.p.clock.now()) {
                rule_starts_said(h);
                content_said(h);
                st.held = st.ahead.take();
            }
        }
        st
    }

    /// The version the signed release list held names by `software_id`
    /// (a CycleReport's), for the Network page's validators (B96).
    pub fn release_named(&self, software_id: &[u8; 32]) -> Option<String> {
        let st = self.lock();
        let held = st.held.as_ref()?;
        held.feed.releases.iter().find(|r| r.software_id().as_ref() == Some(software_id)).map(|r| r.version.clone())
    }

    /// The light-client checkpoint of the list held, when it carries one
    /// (B8): its root and slot. The data source starts a light client with
    /// no state of its own from it when it is newer than the release's.
    pub fn beacon_checkpoint(&self) -> Option<([u8; 32], u64)> {
        let st = self.lock();
        let c = st.held.as_ref()?.feed.beacon_checkpoint.as_ref()?;
        Some((c.root_bytes()?, c.slot))
    }

    /// The network to pass lists on through (the node's).
    pub fn set_network(&self, net: Arc<dyn Network>) {
        *self.net.lock().unwrap_or_else(|p| p.into_inner()) = Some(net);
    }

    /// Whether the chain stopped as this release is too old to follow it:
    /// then, as past the list's deadline, the update comes first, and an
    /// automatic download isn't held for the day's vote
    /// ([`UpdateChecker::overdue`]).
    pub fn set_release_too_old(&self, too_old: node::ReleaseTooOld) {
        *self.release_too_old.lock().unwrap_or_else(|p| p.into_inner()) = Some(too_old);
    }

    /// Whether the update comes first at `now_p` (protocol time): the held
    /// list's deadline for this release has passed (`deadline_unix`), or
    /// the chain stopped as it is too old to follow. Its update then
    /// downloads through the day's vote ([`crate::autodl::hold_end`]).
    fn overdue(&self, deadline_unix: Option<u64>, now_p: u64) -> bool {
        deadline_unix.is_some_and(|d| now_p >= d) || self.too_old_now()
    }

    /// The chain stopped as this release is too old to follow it, as the
    /// chain says now ([`UpdateChecker::set_release_too_old`]).
    fn too_old_now(&self) -> bool {
        self.release_too_old.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_some_and(|f| f())
    }

    /// The view from the state.
    fn recompute(&self, st: &mut State) {
        let mut v = UpdateView {
            state: UpdateVerdict::Unknown,
            check: self.on.load(Ordering::SeqCst),
            url: self.p.url.clone(),
            current: self.p.version.clone(),
            listed: false,
            channel: releases::channel_of(&self.p.version).into(),
            download_url: releases::DOWNLOAD_PAGE.into(),
            source: st.source.map(str::to_string),
            received_unix: st.received_unix,
            checked_unix: st.checked_unix,
            attempted_unix: st.attempted_unix,
            next_check_unix: None,
            // A list held but not saved comes first: after a restart the
            // validator would hold an older one.
            error: st.save_error.clone().or_else(|| st.error.clone()),
            warning: st.warning.clone(),
            // The chain stopped as this release is too old to follow it:
            // the update comes first (UpdateView::vote_first).
            release_too_old: self.too_old_now(),
            ..UpdateView::default()
        };
        if v.check {
            let now_p = self.p.clock.now();
            let now_w = wall_now();
            v.next_check_unix = st.next_wall.map(|w| now_p + w.saturating_sub(now_w));
        }
        if let Some(h) = &st.ahead {
            v.sequence = Some(h.feed.sequence);
            v.error =
                Some("The saved release list is over five minutes ahead of this computer. Check its clock.".into());
        }
        if let Some(h) = &st.held {
            let a = assess(&h.feed, &Build { software_id: self.p.software_id, version: &self.p.version });
            v.state = a.verdict();
            v.current = a.current.clone();
            v.listed = a.listed;
            v.channel = a.channel.clone();
            v.newer = a.newer;
            v.sequence = Some(h.feed.sequence);
            v.min_supported = h.feed.min_supported.clone();
            v.download_url = h.feed.download_page().to_string();
            v.unsafe_reason = a.unsafe_reason.clone();
            if self.p.mainnet {
                v.deadline_unix = a.deadline_unix;
                v.deadline_reason = a.deadline_unix.and(h.feed.deadline_reason.clone());
            }
            if a.newer {
                v.severity = Some(if a.urgent.is_some() { "urgent" } else { "normal" }.into());
                v.reason = a.urgent.as_ref().and_then(|u| u.reason.clone());
            }
            if a.listed && self.running.load(Ordering::SeqCst) && !st.record_frozen {
                let ran_before = st.ran_before;
                self.whats_new_step(&mut st.whats_new, whats_new::Event::Running { version: &a.current, ran_before });
                st.record_kept = true;
            }
            if !st.record_frozen {
                v.whats_new = whats_new::view(&st.whats_new, &h.feed, &a.channel);
            }
            if let Some(r) = &a.latest {
                v.latest = Some(r.version.clone());
                // Listed unsafe itself: its reason, in the list's words.
                v.latest_unsafe = releases::Version::parse(&r.version).ok().and_then(|lv| {
                    h.feed
                        .unsafe_versions
                        .iter()
                        .find(|u| releases::Version::parse(&u.version).is_ok_and(|x| x == lv))
                        .map(|u| u.reason.clone())
                });
                v.notes = Some(r.notes.clone());
                v.notes_url = r.notes_url.clone();
                v.date = Some(r.date.clone());
                v.commit = Some(r.commit.clone());
                // The notes file is the page's to show, not a download.
                v.files = r
                    .files
                    .iter()
                    .filter(|f| f.name != releases::notes::NOTES_FILE)
                    .map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
                    .collect();
            }
        }
        // "Update now": this install's file of the newest release, and the
        // download while it is that file's.
        if let Some(dl) = &self.dl {
            // The held list where the app can read it, so the app checks
            // Install and Go back against 6529's signature itself.
            if let Some(h) = &st.held {
                dl.show_list(h);
            }
            v.install = Some(dl.install().word().into());
            let installable =
                st.held.as_ref().zip(v.latest.as_deref()).is_some_and(|(h, l)| self.installable(&h.feed, l));
            if v.newer && installable {
                v.install_file = dl.install().pick(&v.files).cloned();
            }
            let held = dl.view();
            v.download = held.clone().filter(|d| {
                v.install_file.as_ref().is_some_and(|f| f.name == d.name && f.sha256 == d.sha256)
                    && v.latest.as_deref() == Some(d.version.as_str())
            });
            // A checked file the list no longer offers (newer list, or now
            // marked unsafe) goes, so the app can't install it from disk.
            if v.download.is_none() && held.is_some_and(|d| d.state == node_api::status::FetchState::Ready) {
                dl.cancel();
            }
            let day = u32::try_from(self.p.clock.now() / 86_400).unwrap_or(u32::MAX);
            v.go_back = match (&st.held, dl.previous()) {
                (Some(h), Some(p))
                    if dl.install().goes_back()
                        && self.p.trust.allows_release(&p.version)
                        && releases::assess::fresh_for_install(&h.feed, self.p.clock.now())
                        && may_go_back(&h.feed, &p.version, &v.current, day, self.p.mainnet) =>
                {
                    Some(p.version)
                }
                _ => None,
            };
            // Automatic updates: where the next release is, and the
            // updater's last line.
            let updater = self.updater_files(dl.install());
            // On Windows, an older release of a lower version number can't
            // install over this one: the updater goes back when it holds
            // both installers (its status's back_ready), else that reason
            // first, as turning on automatic updates doesn't lift it.
            // Only an updater that ran within the hour says so.
            let fresh = updater
                .status
                .as_ref()
                .filter(|s| wall_now().saturating_sub(s.ran_unix) < crate::autodl::UPDATER_FRESH);
            let ready = fresh.and_then(|s| s.back_ready.as_deref());
            v.go_back_drop = dl.install() == Install::Windows
                && v.go_back.as_deref().is_some_and(|to| !node_api::install::installs_over(to, &v.current));
            v.go_back_by_updater = v.go_back_drop && v.go_back.as_deref() == ready;
            v.go_back_blocked = v.go_back.as_deref().and_then(|to| {
                let drop = if v.go_back_by_updater {
                    None
                } else {
                    dl.install().go_back_blocked(to, &v.current).map(|line| {
                        // When it opens, or how to go back by hand, as the
                        // updater says of this Go back; an updater that
                        // held it and hasn't run lately says nothing yet.
                        let waits = |s: &node_api::install::UpdaterStatus| s.back_waits.clone().filter(|w| w.to == to);
                        let held = |s: &node_api::install::UpdaterStatus| {
                            s.back_ready.as_deref() == Some(to) || waits(s).is_some()
                        };
                        match (fresh, &updater.status) {
                            (Some(s), _) => waits(s).map_or(line, |w| w.line),
                            (None, Some(s)) if held(s) => {
                                "Go back opens once the automatic updater runs again.".to_string()
                            }
                            _ => line,
                        }
                    })
                };
                drop.or_else(|| go_back_blocked(to, self.auto.load(Ordering::SeqCst)))
            });
            let offer = match (&v.install_file, &v.latest) {
                (Some(f), Some(ver)) if v.newer => Some(crate::autodl::Offer { version: ver, sha256: &f.sha256 }),
                _ => None,
            };
            let kept = self.auto_kept.lock().unwrap_or_else(|p| p.into_inner());
            let quiet = self
                .updater_quiet
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .look(updater.status.as_ref().map(|s| s.ran_unix), Instant::now());
            let now_p = self.p.clock.now();
            let overdue = self.overdue(v.deadline_unix, now_p);
            v.auto = Some(crate::autodl::view_held(
                self.auto.load(Ordering::SeqCst),
                v.check,
                &kept,
                offer,
                v.download.as_ref(),
                &updater,
                quiet,
                crate::autodl::updater_unset(dl.install(), quiet),
                wall_now(),
                now_p,
                Some(crate::autodl::ThisRun { release: &v.current, started_unix: self.started_unix }),
                overdue,
            ));
            // A restart the updater waited for that has happened: what
            // comes next, until its next run says it.
            let (current, newer) = (v.current.clone(), v.newer);
            if let Some(a) = v.auto.as_mut() {
                let left = a.refused.as_ref().map(|r| r.version.clone());
                // The computer started since the updater's last run.
                let restarted = updater.status.as_ref().is_some_and(|s| crate::updater::boot_time() > s.ran_unix);
                a.waiting_for = crate::autodl::as_of_now_since(
                    a.waiting_for.as_deref(),
                    &current,
                    newer,
                    left.as_deref(),
                    restarted,
                );
            }
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(image) = &self.image {
            image.describe(self, st, &mut v);
        }
        st.view = v;
    }

    /// Keeps [`crate::autodl::FILE`]; a save that fails is logged, and the
    /// wait is drawn again after a restart.
    fn save_auto(&self, k: &crate::autodl::Kept) {
        if let Err(e) = (self.save)(&self.p.dir, crate::autodl::FILE, &k.bytes()) {
            tracing::warn!("automatic updates: {} could not be kept: {e}", crate::autodl::FILE);
        }
    }

    /// The updater's two files in its folder, as the page and automatic
    /// updates read them: read again when one changed (its time or length),
    /// else at most every [`AUTO_EVERY`].
    fn updater_files(&self, install: Install) -> crate::autodl::Updater {
        let Some(dir) = self.updater_dir.clone().or_else(|| node_api::install::updater_dir_here(install)) else {
            return crate::autodl::Updater::default();
        };
        let stamp_of =
            |name: &str| std::fs::metadata(dir.join(name)).ok().map(|m| (m.modified().unwrap_or(UNIX_EPOCH), m.len()));
        let stamp =
            [stamp_of(node_api::install::UPDATER_STATUS_FILE), stamp_of(node_api::install::UPDATER_RESULT_FILE)];
        let mut seen = self.updater_seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((at, s, u)) = &*seen {
            if *s == stamp && at.elapsed() < AUTO_EVERY {
                return u.clone();
            }
        }
        let u = crate::autodl::Updater::read(&dir);
        *seen = Some((Instant::now(), stamp, u.clone()));
        u
    }

    /// Automatic updates, the node's side ([`crate::autodl`]): a newer
    /// release's download once its random wait is over, as Update now's,
    /// but not while the next day's vote is near ([`crate::autodl::held_until`]);
    /// on Windows, the way back while this release is the newest. At most
    /// every [`AUTO_EVERY`].
    fn auto_tick(&self, _status: Option<&dyn node_api::StatusApi>, _stop: &AtomicBool) {
        if !self.on.load(Ordering::SeqCst) || !self.auto.load(Ordering::SeqCst) {
            return;
        }
        let Some(dl) = self.dl.clone() else { return };
        {
            let mut at = self.auto_at.lock().unwrap_or_else(|p| p.into_inner());
            if at.is_some_and(|t| t.elapsed() < AUTO_EVERY) {
                return;
            }
            *at = Some(Instant::now());
        }
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        if let Some(image) = &self.image {
            if _status.is_none_or(|status| image.tick(self, &dl, status, _stop)) {
                return;
            }
        }
        let (offer, way_back, deadline) = {
            let mut st = self.lock();
            self.recompute(&mut st);
            let v = &st.view;
            let deadline = v.deadline_unix;
            let offer = v.install_file.clone().zip(v.latest.clone()).filter(|_| v.newer);
            // This release's own installer, while it is the newest.
            let way_back = st
                .held
                .as_ref()
                .filter(|_| dl.install() == Install::Windows && v.listed && !v.newer)
                .and_then(|h| h.feed.releases.iter().find(|r| r.version == v.current))
                .and_then(|r| {
                    let files: Vec<UpdateFile> = r
                        .files
                        .iter()
                        .map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
                        .collect();
                    dl.install().pick(&files).cloned().map(|f| (r.version.clone(), f))
                });
            (offer, way_back, deadline)
        };
        let (now, now_p) = (wall_now(), self.p.clock.now());
        // 0.31.1: no hold once the update comes first.
        let overdue = self.overdue(deadline, now_p);
        // The way back's download too, treated as cut short, so it
        // resumes once the hold ends.
        if crate::autodl::hold_end(now_p, overdue).is_some() && self.way_back_running.load(Ordering::SeqCst) {
            dl.pause_way_back();
            self.way_back_here.store(false, Ordering::SeqCst);
        }
        // An automatic download under way as the hold around the vote
        // begins stops there, its part kept; it resumes after.
        if self.auto_dl.load(Ordering::SeqCst)
            && crate::autodl::hold_end(now_p, overdue).is_some()
            && dl.view().is_some_and(|v| v.state == node_api::status::FetchState::Downloading)
        {
            tracing::info!("automatic updates: the download waits for the day's vote, and resumes after");
            dl.pause_if(&self.auto_dl);
        }
        let mut kept = self.auto_kept.lock().unwrap_or_else(|p| p.into_inner());
        let before = kept.clone();
        // A release the updater refuses isn't downloaded by itself.
        let updater = self.updater_files(dl.install());
        let offer = offer.filter(|(f, version)| {
            !crate::autodl::refused(&updater, &crate::autodl::Offer { version, sha256: &f.sha256 })
        });
        if let Some((f, version)) = offer {
            let d = crate::autodl::due(kept.due.as_ref(), &version, &f.sha256, now, random_below(u64::MAX));
            let mine = dl.view().filter(|x| x.version == version && x.sha256 == f.sha256);
            let state = mine.as_ref().map(|x| x.state);
            // Read only when it counts: with no download, once it is due.
            let part = state.is_none() && now >= d.download_at_unix && dl.holds_part(&version, &f.sha256);
            // Held while the next vote is near, as the page says.
            let next = match crate::autodl::step_held_for(&d, state, part, now, now_p, overdue) {
                // Update now's download, past its own time, counts as its
                // start: cancelled, it waits an hour or two.
                crate::autodl::Step::Wait => crate::autodl::by_hand(d, state, now),
                crate::autodl::Step::Retry => {
                    // Why, kept for the page while the next try waits; a
                    // download cancelled, or gone with a restart, has none.
                    let why = mine.filter(|x| x.state == node_api::status::FetchState::Failed).and_then(|x| x.error);
                    tracing::info!(
                        "automatic updates: the download of {version} didn't finish ({}); it's tried again later",
                        why.as_deref().unwrap_or("cancelled, or the validator restarted")
                    );
                    crate::autodl::retry(&d, now, random_below(crate::autodl::RETRY), why)
                }
                crate::autodl::Step::Start => {
                    tracing::info!("automatic updates: downloading {version} by itself");
                    drop(kept);
                    // Marked first: Update now pressed meanwhile clears it.
                    self.auto_dl.store(true, Ordering::SeqCst);
                    if let Err(e) = self.start_download() {
                        self.auto_dl.store(false, Ordering::SeqCst);
                        tracing::info!("automatic updates: {e}");
                    }
                    kept = self.auto_kept.lock().unwrap_or_else(|p| p.into_inner());
                    // A new try: the last one's failure is no longer the news.
                    crate::autodl::Due { attempted_unix: Some(now), last_error: None, ..d }
                }
            };
            kept.due = Some(next);
        }
        if let Some((version, f)) = way_back.filter(|(v, f)| !dl.way_back_held(v, f)) {
            let first = kept.way_back.as_ref().filter(|d| d.version == version && d.sha256 == f.sha256).cloned();
            let d = first.unwrap_or_else(|| crate::autodl::Due {
                version: version.clone(),
                sha256: f.sha256.clone(),
                first_seen_unix: now,
                download_at_unix: now + random_below(crate::autodl::WAY_BACK_MAX),
                failures: 0,
                attempted_unix: None,
                last_error: None,
            });
            let url = node_api::install::file_url(&self.p.url, &version, &f.name);
            let held = now_p < crate::autodl::start_at((now_p + d.download_at_unix).saturating_sub(now), now_p);
            let running = self.way_back_running.load(Ordering::SeqCst);
            if !running && d.attempted_unix.is_some() && self.way_back_here.swap(false, Ordering::SeqCst) {
                // Started by this run of the node, and ended without the
                // file: again an hour or two later.
                kept.way_back = Some(crate::autodl::retry(&d, now, random_below(crate::autodl::RETRY), None));
            } else if now >= d.download_at_unix && !held && !self.way_back_running.swap(true, Ordering::SeqCst) {
                // Started; or, cut short by a restart of the node, resumed
                // at once.
                kept.way_back = Some(crate::autodl::Due { attempted_unix: Some(now), ..d });
                self.way_back_here.store(true, Ordering::SeqCst);
                if let Some(url) = url {
                    let t = crate::download::Target {
                        version: version.clone(),
                        name: f.name.clone(),
                        size: f.size,
                        sha256: f.sha256.clone(),
                        url,
                        from: version.clone(),
                        previous: None,
                    };
                    let (dl, running) = (dl.clone(), self.way_back_running.clone());
                    let spawned = std::thread::Builder::new().name("validator-way-back".into()).spawn(move || {
                        tracing::info!("automatic updates: downloading {} of {}, the way back", t.name, t.version);
                        if let Err(e) = dl.fetch_way_back(&t) {
                            tracing::info!("automatic updates: the way back didn't download: {e}");
                        }
                        running.store(false, Ordering::SeqCst);
                    });
                    if spawned.is_err() {
                        self.way_back_running.store(false, Ordering::SeqCst);
                    }
                } else {
                    self.way_back_running.store(false, Ordering::SeqCst);
                }
            } else if kept.way_back.as_ref() != Some(&d) && now < d.download_at_unix {
                kept.way_back = Some(d);
            }
        }
        if *kept != before {
            self.save_auto(&kept);
        }
    }

    /// What's new after `e`, kept when it changed. A save that fails keeps
    /// it in memory: after a restart the card may show again.
    fn whats_new_step(&self, record: &mut whats_new::Record, e: whats_new::Event<'_>) {
        let next = whats_new::step(record, e);
        if next == *record {
            return;
        }
        if let Err(e) = (self.save)(&self.p.dir, whats_new::FILE, &whats_new::bytes(&next)) {
            tracing::warn!("What's new could not be kept in {}: {e}", self.p.dir.display());
        }
        *record = next;
    }

    /// One round of release notes fetches ([`crate::notes`]), with the
    /// list held, outside the lock; it stops between files once the check
    /// is off or `stop` is set.
    fn notes_round(&self, stop: &AtomicBool) {
        let held = {
            let st = self.lock();
            st.held.as_ref().map(|h| (h.feed.clone(), st.view.channel.clone()))
        };
        let Some((feed, channel)) = held else { return };
        let go = || self.on.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst);
        let kept = self.notes.round(&*self.p.fetcher, &self.p.url, &feed, &channel, &*self.save, &go, wall_now());
        if kept > 0 {
            let mut st = self.lock();
            self.recompute(&mut st);
        }
    }

    /// "Update now": starts the download of this install's file of the
    /// newest release.
    fn start_download(&self) -> Result<UpdateView, String> {
        let Some(dl) = self.dl.clone() else {
            return Err("This validator updates by hand. Download the new release from the download page.".into());
        };
        let target = {
            let mut st = self.lock();
            self.recompute(&mut st);
            let v = &st.view;
            let page = v.download_url.trim_start_matches("https://").trim_end_matches('/').to_string();
            let (Some(latest), true) = (v.latest.clone(), v.newer) else {
                return Err("This is the newest release, so there is nothing to download.".into());
            };
            if !st.held.as_ref().is_some_and(|h| releases::assess::fresh_for_install(&h.feed, self.p.clock.now())) {
                return Err("Check for a recent release list before downloading an update.".into());
            }
            if !self.p.trust.allows_release(&latest) || !st.held.as_ref().is_some_and(|h| may_install(&h.feed, &latest))
            {
                return Err(format!(
                    "6529's release list marks {latest} as a release not to run, so Update now doesn't offer it. The download page at {page} has the release to install."
                ));
            }
            let day = u32::try_from(self.p.clock.now() / 86_400).unwrap_or(u32::MAX);
            if !releases::meets_chain_floor(&latest, day) {
                return Err(format!("{latest} no longer follows the chain. Check for a newer release at {page}."));
            }
            let Some(f) = v.install_file.clone() else {
                return Err(format!(
                    "6529's release list names no file this validator can install by itself. Download {latest} from {page}."
                ));
            };
            let url = node_api::install::file_url(&self.p.url, &latest, &f.name)
                .ok_or_else(|| format!("{latest} can't be downloaded from here. Download it from {page}."))?;
            // This release's own file, for the app's way back.
            let previous = st.held.as_ref().and_then(|h| {
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if let Some(image) = &self.image {
                    return image.running_file(&h.feed);
                }
                let mine = h.feed.releases.iter().find(|r| v.listed && r.version == v.current)?;
                let files: Vec<UpdateFile> = mine
                    .files
                    .iter()
                    .map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
                    .collect();
                dl.install().pick(&files).cloned()
            });
            crate::download::Target {
                version: latest,
                name: f.name,
                size: f.size,
                sha256: f.sha256,
                url,
                from: v.current.clone(),
                previous,
            }
        };
        dl.start(target);
        let mut st = self.lock();
        self.recompute(&mut st);
        Ok(st.view.clone())
    }

    /// Takes a verified list from `source`. `Greater`: it is newer and now
    /// held; `Equal`: the held one; `Less`: older, refused.
    fn take(&self, st: &mut State, h: Held, source: &'static str) -> std::cmp::Ordering {
        use std::cmp::Ordering as O;
        let order = match st.held.as_ref().or(st.ahead.as_ref()) {
            None => O::Greater,
            Some(old) => old.compare(&h),
        };
        match order {
            O::Greater => {
                // Kept before anything else, in one step: the floor survives
                // a restart. If the save fails, the file keeps the list held
                // before, and the view says so; this one is still shown.
                let saved = (self.save)(&self.p.dir, HELD_FILE, &h.envelope());
                match &saved {
                    Ok(()) => {
                        st.save_error = None;
                        self.remove_legacy();
                    }
                    Err(e) => {
                        let words = save_words(&self.p.dir, e);
                        tracing::warn!("{words}");
                        st.save_error = Some(words);
                    }
                }
                let a = assess(&h.feed, &Build { software_id: self.p.software_id, version: &self.p.version });
                tracing::info!(
                    sequence = h.feed.sequence,
                    from = source,
                    "release list {}: {}",
                    h.feed.sequence,
                    match (&a.latest, a.newer) {
                        (Some(r), true) => format!("{} is available (this is {})", r.version, a.current),
                        _ => format!("{} is the newest release for this build", a.current),
                    }
                );
                rule_starts_said(&h);
                content_said(&h);
                pq_said(&h, self.p.trust);
                st.warning = None;
                st.ahead = None;
                #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
                if let Some(image) = &self.image {
                    image.remember(self, &h);
                }
                st.held = Some(h);
                st.source = Some(source);
                st.received_unix = Some(self.p.clock.now());
                self.notes_due.store(true, Ordering::SeqCst);
            }
            O::Equal => {
                if st.warning.is_none() {
                    if let Some(old) = st.held.as_ref().or(st.ahead.as_ref()).filter(|old| !same_payload(old, &h)) {
                        let warning = disagreement(old, &h);
                        tracing::warn!("{warning}");
                        st.warning = Some(warning);
                    }
                }
                // KMS signs with a fresh nonce: the same list may come with
                // another signature, or 6529 may have reissued the bytes.
                // The first one held stays, and is saved again if its save
                // failed.
                if st.save_error.is_some() {
                    self.save_held(st);
                }
            }
            O::Less => {}
        }
        order
    }

    /// Fetches the list and its signature.
    fn fetch_pair(&self) -> Result<(Vec<u8>, Vec<u8>), String> {
        let get = |url: String, max: usize| {
            let r = Request { method: Method::Get, url, user_agent: GENERIC_USER_AGENT.into(), max_bytes: max as u64 };
            self.p.fetcher.fetch(&r).map_err(|e| fetch_words(&e))
        };
        let json = get(self.p.url.clone(), releases::MAX_FEED_BYTES)?;
        let sig = get(format!("{}.sig", self.p.url), releases::MAX_SIG_BYTES)?;
        Ok((json, sig))
    }

    /// One check now: fetch, verify, keep a newer list and pass it on.
    pub fn check(&self) -> UpdateView {
        let _one = self.fetching.lock().unwrap_or_else(|p| p.into_inner());
        let attempted = self.p.clock.now();
        let fetched = self.fetch_pair();
        let verified = fetched.and_then(|(json, sig)| match Held::verify_at(&json, &sig, self.p.trust, attempted) {
            // The two files may have been caught between two uploads: the
            // signature once more.
            Err(FeedError::BadSignature) => {
                let again = self.fetch_pair()?;
                Held::verify_at(&again.0, &again.1, self.p.trust, attempted).map_err(|e| feed_words(&e))
            }
            other => other.map_err(|e| feed_words(&e)),
        });
        let mut st = self.lock();
        st.attempted_unix = Some(attempted);
        let ok = match verified {
            Ok(h) => match self.take(&mut st, h, FROM_6529) {
                std::cmp::Ordering::Less => {
                    st.error = Some(format!(
                        "the release list at {} is older than the one this validator holds",
                        crate::config::origin(&self.p.url)
                    ));
                    false
                }
                order => {
                    if order == std::cmp::Ordering::Greater {
                        st.publish_due = Some(Instant::now());
                        st.publish_tries = 0;
                    }
                    st.error = None;
                    st.checked_unix = Some(attempted);
                    true
                }
            },
            Err(e) => {
                st.error = Some(e);
                false
            }
        };
        if ok {
            st.failures = 0;
            self.notes_due.store(true, Ordering::SeqCst);
        } else {
            st.failures += 1;
            tracing::info!("couldn't check for updates: {}", st.error.as_deref().unwrap_or(""));
        }
        let now = wall_now();
        st.next_wall = Some(if !ok && st.failures <= 3 {
            now + 300 + random_below(600)
        } else {
            next_hour_slot(now, random_below(3600))
        });
        self.recompute(&mut st);
        st.view.clone()
    }

    /// Passes the held list on when due.
    fn publish_if_due(&self) {
        let (envelope, tries) = {
            let mut st = self.lock();
            let due = st.publish_due.is_some_and(|t| Instant::now() >= t);
            let Some(h) = st.held.as_ref().filter(|_| due) else { return };
            let env = h.envelope();
            st.publish_tries += 1;
            (env, st.publish_tries)
        };
        let net = self.net.lock().unwrap_or_else(|p| p.into_inner()).clone();
        let result = match net {
            Some(n) if !n.peers().is_empty() => n.publish(TopicKind::Releases, envelope).map_err(|e| e.to_string()),
            Some(_) => Err("no peer yet".to_string()),
            None => Err("no network".to_string()),
        };
        let mut st = self.lock();
        match result {
            Ok(()) => {
                st.publish_due = None;
                st.last_publish = Some(Instant::now());
            }
            Err(e) if tries < START_PUBLISH_TRIES => {
                tracing::debug!("the release list is not passed on yet: {e}");
                st.publish_due = Some(Instant::now() + Duration::from_secs(60));
            }
            Err(_) => st.publish_due = None,
        }
    }

    /// The scheduler: checks when due, passes the list on when due, until
    /// `stop`.
    pub fn spawn(self: &Arc<Self>, stop: Arc<AtomicBool>, status: Arc<dyn node_api::StatusApi>) {
        let me = self.clone();
        // The notes' first round follows the first check (15 to 75 s, so
        // Tor can connect), which makes it due.
        self.start_keeping();
        // A Go back asked over another release, or more than a day ago, is
        // no request any more.
        if let Some(dl) = &self.dl {
            dl.forget_stale_back(node_api::RELEASE, wall_now());
        }
        {
            let mut st = self.lock();
            st.next_wall = Some(wall_now() + 15 + random_below(60));
            if st.held.is_some() {
                st.publish_due = Some(Instant::now() + Duration::from_secs(120));
            }
            self.recompute(&mut st);
        }
        let spawned = std::thread::Builder::new().name("validator-update".into()).spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(1));
                me.tick(&stop, Some(status.as_ref()));
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("the release check could not start: {e}");
        }
    }

    /// The running node keeps What's new from now on. A fresh install whose
    /// empty record couldn't be kept as the checker started tries once more
    /// here.
    fn start_keeping(&self) {
        self.running.store(true, Ordering::SeqCst);
        let mut st = self.lock();
        if !st.record_kept && !st.ran_before {
            let empty = whats_new::Record::default();
            match (self.save)(&self.p.dir, whats_new::FILE, &whats_new::bytes(&empty)) {
                Ok(()) => st.record_kept = true,
                Err(e) => tracing::warn!("What's new could not be kept in {}: {e}", self.p.dir.display()),
            }
        }
        self.recompute(&mut st);
    }

    /// One pass of the scheduler: the check when due, the list passed on
    /// when due (before the notes, so peers hear of a release first), then
    /// a round of notes when due. The notes only while the check is on:
    /// off, the validator asks 6529.io for nothing.
    fn tick(&self, stop: &AtomicBool, status: Option<&dyn node_api::StatusApi>) {
        let due = self.on.load(Ordering::SeqCst) && self.lock().next_wall.is_some_and(|t| wall_now() >= t);
        if due {
            self.check();
        }
        self.publish_if_due();
        self.auto_tick(status, stop);
        if self.on.load(Ordering::SeqCst) && self.notes_due.swap(false, Ordering::SeqCst) {
            self.notes_round(stop);
        }
    }

    /// Whether `from` may send another list now (and counts it).
    fn within_rate(&self, st: &mut State, from: &PeerRef) -> bool {
        let now = Instant::now();
        if st.rates.len() >= RATE_PEERS {
            st.rates.retain(|_, (since, _)| now.duration_since(*since) < Duration::from_secs(3600));
            if st.rates.len() >= RATE_PEERS {
                st.rates.clear();
            }
        }
        let e = st.rates.entry(from.0.clone()).or_insert((now, 0));
        if now.duration_since(e.0) >= Duration::from_secs(3600) {
            *e = (now, 0);
        }
        e.1 += 1;
        e.1 <= OFFERS_PER_PEER_PER_HOUR
    }
}

/// Compare verified lists as JSON, including fields this build doesn't
/// use. A fresh signature or different spacing can change the signed bytes.
fn same_payload(a: &Held, b: &Held) -> bool {
    if a.json == b.json {
        return true;
    }
    let parse = |h: &Held| serde_json::from_slice::<serde_json::Value>(&h.json);
    let (Ok(serde_json::Value::Object(mut left)), Ok(serde_json::Value::Object(mut right))) = (parse(a), parse(b))
    else {
        return false;
    };
    left.remove(releases::pq::FIELD);
    right.remove(releases::pq::FIELD);
    left == right
}

/// Give the exact ECDSA signing digests so each list can be identified
/// from its signed bytes, including its post-quantum co-signature.
pub(crate) fn disagreement(kept: &Held, other: &Held) -> String {
    let digest = |h: &Held| releases::hex(&releases::digest(&h.json));
    format!(
        "Two signed release lists disagree at sequence {}. The kept list has digest {}. The other has digest {}.",
        kept.feed.sequence,
        digest(kept),
        digest(other)
    )
}

/// A peer sent an older list than the one held: the sender is behind, so
/// ours is passed on, at most every ten minutes, so it (and the mesh)
/// catches up. Not when only a home's onion host had the old list: the
/// session host's publish would show a peer of both hosts that the two
/// belong together (`PeerRef::via_onion_host`).
fn pass_ours_on(st: &mut State, from: &PeerRef) {
    let recent = st.last_publish.is_some_and(|t| t.elapsed() < REPUBLISH_EVERY);
    if !recent && st.publish_due.is_none() && !from.via_onion_host() {
        st.publish_due = Some(Instant::now());
        st.publish_tries = START_PUBLISH_TRIES - 1;
    }
}

impl ReleaseFeed for UpdateChecker {
    fn offer(&self, envelope: &[u8], from: &PeerRef) -> Verdict {
        if !self.within_rate(&mut self.lock(), from) {
            return Verdict::Ignore;
        }
        let Ok((json, sig)) = releases::envelope::decode(envelope) else { return Verdict::Reject };
        let held = match Held::verify(json, sig, self.p.trust) {
            Ok(h) if !releases::assess::published_by(&h.feed, self.p.clock.now()) => return Verdict::Ignore,
            Ok(h) => h,
            // A later format, or a successor key a later release trusts:
            // not this node's to judge, and not the sender's fault.
            Err(FeedError::Format(n)) if n > releases::FEED_FORMAT => return Verdict::Ignore,
            Err(FeedError::UnknownKey(_)) => return Verdict::Ignore,
            // 6529 signed it and it keeps the rules, but it lacks the
            // co-signature this release requires: releases before this one
            // take and pass on such a list, so the sender isn't at fault.
            // Not held, not passed on, never counted against the sender. One
            // older than the list held still gets ours passed on.
            Err(e) if e.is_co_signature() => {
                let mut st = self.lock();
                let older = releases::Feed::parse(json)
                    .is_ok_and(|f| st.held.as_ref().is_some_and(|h| f.sequence < h.feed.sequence));
                if older {
                    pass_ours_on(&mut st, from);
                }
                return Verdict::Ignore;
            }
            Err(_) => return Verdict::Reject,
        };
        let mut st = self.lock();
        let verdict = match self.take(&mut st, held, FROM_PEERS) {
            std::cmp::Ordering::Greater => Verdict::Accept,
            std::cmp::Ordering::Equal => Verdict::Ignore,
            std::cmp::Ordering::Less => {
                if st.held.is_some() {
                    pass_ours_on(&mut st, from);
                }
                Verdict::Reject
            }
        };
        if verdict == Verdict::Accept {
            self.recompute(&mut st);
        }
        verdict
    }
}

impl Updates for UpdateChecker {
    fn view(&self) -> UpdateView {
        let mut st = self.lock();
        // Times move: the next check's protocol time follows the clock.
        self.recompute(&mut st);
        st.view.clone()
    }

    fn check_now(&self) -> UpdateView {
        self.check()
    }

    fn set_check(&self, on: bool) {
        let was = self.on.swap(on, Ordering::SeqCst);
        let mut st = self.lock();
        if on && !was {
            // Turned on: a check within the minute.
            st.next_wall = Some(wall_now() + 5 + random_below(55));
        }
        tracing::info!("the release check is {}", if on { "on" } else { "off" });
        self.recompute(&mut st);
    }

    fn set_auto(&self, on: bool) {
        self.auto.store(on, Ordering::SeqCst);
        tracing::info!("automatic updates are {}", if on { "on" } else { "off" });
        let mut st = self.lock();
        self.recompute(&mut st);
    }

    fn auto_result_seen(&self, at_unix: u64) -> UpdateView {
        {
            let mut kept = self.auto_kept.lock().unwrap_or_else(|p| p.into_inner());
            if kept.seen_result_at.is_none_or(|s| s < at_unix) {
                kept.seen_result_at = Some(at_unix);
                self.save_auto(&kept);
            }
        }
        let mut st = self.lock();
        self.recompute(&mut st);
        st.view.clone()
    }

    fn history_checkpoints(&self) -> Vec<String> {
        self.lock().held.as_ref().map(|h| h.feed.checkpoints.clone()).unwrap_or_default()
    }

    fn backup_duty(&self) -> bool {
        // The newest verified list held, read from disk at start, so a
        // saved `false` holds across a restart: only its own
        // `backup_duty: false` turns the chain's backup duty off. With no
        // list held, as on a devnet with no feed, the duty is on.
        self.lock().held.as_ref().is_none_or(|h| h.feed.backup_duty())
    }

    fn rule_starts(&self, chain: &[u8; 32]) -> Option<node_api::ports::ListedRuleStarts> {
        // The newest verified list held, read from disk at start, as for
        // `backup_duty`: a list from 6529.io or a peer is held only once
        // its signature verified and its sequence is the highest seen.
        // Whether it names a newer release is the list's own assessment,
        // not the view's, which this read never rebuilds.
        let st = self.lock();
        let held = st.held.as_ref()?;
        let starts = held.feed.rule_starts_of(chain);
        if starts.is_empty() {
            return None;
        }
        let newer = assess(&held.feed, &Build { software_id: self.p.software_id, version: &self.p.version }).newer;
        Some(node_api::ports::ListedRuleStarts { sequence: held.feed.sequence, starts, newer })
    }

    fn content(&self) -> Option<releases::content::ContentPointers> {
        // The newest verified list held, as for `rule_starts`. A `content`
        // that breaks its rules was read as absent (`Feed::parse`): the
        // list's releases count all the same.
        self.lock().held.as_ref().and_then(|h| h.feed.content.clone())
    }

    fn download(&self) -> Result<UpdateView, String> {
        // Update now's: never paused for the vote.
        self.auto_dl.store(false, Ordering::SeqCst);
        self.start_download()
    }

    fn cancel_download(&self) -> UpdateView {
        if let Some(dl) = &self.dl {
            dl.cancel();
        }
        self.view()
    }

    fn ask_back(&self, to: &str) -> Result<(String, u64), String> {
        let v = self.view();
        let Some(dl) = self.dl.as_ref().filter(|d| d.install() == Install::Windows) else {
            return Err("Only Windows asks the updater to go back.".into());
        };
        if v.go_back.as_deref() != Some(to) || node_api::install::installs_over(to, &v.current) {
            return Err(format!("{to} isn't the release the updater goes back to from {}.", v.current));
        }
        if let Some(why) = &v.go_back_blocked {
            return Err(why.clone());
        }
        if !v.go_back_by_updater {
            return Err(format!("This computer doesn't hold {to}'s installer, so it can't go back to it."));
        }
        let ran = self.updater_files(Install::Windows).status.map_or(0, |s| s.ran_unix);
        let now = wall_now();
        dl.ask_back(to, &v.current, now, ran)?;
        tracing::info!("update: the holder asked through the app to go back from {} to {to}", v.current);
        Ok((to.to_string(), now))
    }

    fn releases(&self) -> Option<ReleasesView> {
        let (feed, v) = {
            let mut st = self.lock();
            self.recompute(&mut st);
            (st.held.as_ref().map(|h| h.feed.clone()), st.view.clone())
        };
        // The files are read and checked outside the lock.
        Some(self.notes.view(feed.as_ref(), &v.current, v.listed, &v.channel, v.check))
    }

    fn whats_new_seen(&self, version: &str) -> UpdateView {
        let mut st = self.lock();
        if !st.record_frozen {
            self.whats_new_step(&mut st.whats_new, whats_new::Event::Seen { version });
        }
        self.recompute(&mut st);
        st.view.clone()
    }
}

// ------------------------------------------------------------------ CLI --

/// The view in plain words, for `validator update check` and the status.
///
/// `horizon`: when this validator stops reading Ethereum (mainnet), as the
/// status's `update_by_unix`; with the list's deadline it says when this
/// release no longer signs. From 48 hours before it, with a newer release
/// listed, the node's one line says it, in place of the list's deadline
/// as the node's one UPDATE_DEADLINE does (node-api updates.rs
/// horizon_alert).
pub fn words(v: &UpdateView, horizon: Option<u64>, now: u64, paused: bool) -> String {
    use std::fmt::Write;
    let mut o = String::new();
    let latest = v.latest.as_deref().unwrap_or("");
    // What it is, then the one thing to do, in the words of `validator
    // status` and the page's strip (sentence case: language round 5,
    // capitals read as shouting).
    let first_up = |t: &str| {
        let t = t.trim().trim_end_matches('.');
        let mut c = t.chars();
        c.next().map(|f| format!("{}{}.", f.to_uppercase(), c.as_str())).unwrap_or_default()
    };
    let page = v.download_url.trim_start_matches("https://").trim_end_matches('/');
    let image_ready = v.install.as_deref() == Some("appimage") && v.restart_step().is_some();
    if let Some(why) = &v.unsafe_reason {
        let _ = writeln!(o, "Urgent: {} is listed as unsafe. {}", v.current, first_up(why));
        // Past the horizon it makes no daily signatures but may still vote
        // on the chain: the pause stays (the node's UNSAFE_RELEASE).
        if stopped(horizon, now) {
            let _ = writeln!(o, "  It has stopped reading Ethereum, so it makes no daily signatures.");
        }
        if image_ready {
            if !paused {
                let _ = writeln!(o, "  Run validator pause now before switching releases.");
            }
        } else if v.newer && v.latest_unsafe.is_none() && stopped(horizon, now) {
            let _ = writeln!(o, "  Run validator pause now, then install {latest} from {page}.");
        } else if v.newer && v.latest_unsafe.is_none() {
            let _ = writeln!(o, "  Run validator pause, or install {latest} from {page}.");
        } else {
            let _ = writeln!(o, "  Run validator pause until a fixed release is on {page}.");
        }
    }
    // Installed, Windows' restart to come, whatever the switch says.
    let restart = v
        .auto
        .as_ref()
        .and_then(|a| a.waiting_for.as_deref())
        .and_then(node_api::sm::auto::restart_for)
        .filter(|t| *t != v.current);
    if let Some(why) = v.latest_unsafe.as_deref().filter(|_| v.newer) {
        // The newest release listed unsafe itself: nothing to install.
        let _ = writeln!(o, "Validator {latest} is listed as unsafe, so it isn't installed. {}", sentence_of(why));
    } else if v.newer && v.severity.as_deref() == Some("urgent") {
        let why = v.reason.as_deref().map(|r| format!(" ({})", r.trim().trim_end_matches('.'))).unwrap_or_default();
        let _ = writeln!(o, "Urgent: {latest} is an urgent update{why}.");
        if let Some(to) = restart {
            let _ = writeln!(o, "  {to} is installed. Restart Windows to finish installing it.");
        } else if image_ready {
            let _ = writeln!(o, "  This validator is still running {}.", v.current);
        } else if v.installs_by_itself() {
            let _ = writeln!(o, "  {}", auto_says(v, !signs_on(v, horizon, now), stopped(horizon, now), paused));
        } else if let Some(w) = busy(v) {
            // The updater's line after Windows restarted gives its own time.
            let takes =
                if w.starts_with("Windows has restarted, and ") { "" } else { " The check takes up to 10 minutes." };
            let _ = writeln!(o, "  {w}{takes}");
        } else if went_back(v, horizon, now) {
            let _ = writeln!(o, "  {}", node_api::status::went_back_words(latest));
        } else if stalled(v) {
            let _ = writeln!(
                o,
                "  It hasn't installed by itself. Restart this computer, or install it from the Update page."
            );
        } else if stopped(horizon, now) {
            // Past the horizon it makes no daily signatures: never "keeps
            // signing"; urgent is one phrase, Update now (rc.25).
            let _ = writeln!(o, "  Update now. Until then {} makes no daily signatures.", v.current);
        } else {
            let _ = writeln!(o, "  Install it as soon as you can. Until then {} keeps signing.", v.current);
        }
    // With automatic updates on, their own line below says what happens to
    // it, Update now included: one answer, never also "install it".
    } else if let Some(to) = restart.filter(|_| v.newer) {
        let _ =
            writeln!(o, "Validator {latest} is available. {to} is installed. Restart Windows to finish installing it.");
    } else if image_ready
        || v.installs_by_itself()
        || (v.newer && v.check && v.auto.as_ref().is_some_and(|a| a.on && a.state != node_api::status::AUTO_BLOCKED))
    {
        let _ = writeln!(o, "Validator {latest} is available.");
    } else if v.newer {
        // Beside the horizon's line (below), never "when it suits you".
        if node_api::updates::horizon_alert(v, horizon, now).is_some() {
            let _ = writeln!(o, "Validator {latest} is available.");
        } else {
            let _ = writeln!(o, "Validator {latest} is available. Install it when it suits you.");
        }
    } else if v.state != UpdateVerdict::Unknown {
        let when = v.checked_unix.map(|t| format!(" (checked {})", common::time_of(t))).unwrap_or_default();
        let _ = writeln!(o, "You're on the newest release, {}{when}.", v.current);
        // Past the horizon with nothing newer: what Today and validator
        // status say (rc.25).
        if stopped(horizon, now) {
            let _ = writeln!(o, "  This release no longer reads Ethereum. Install the next release once it's out.");
        }
    }
    if v.newer {
        if let Some(notes) = &v.notes {
            let date = v.date.as_deref().map(|d| format!("Released {d}. ")).unwrap_or_default();
            for line in format!("{date}{notes}").lines() {
                let _ = writeln!(o, "  {line}");
            }
        }
    }
    // Listed unsafe itself, it isn't for downloading or installing.
    if v.newer && v.latest_unsafe.is_none() {
        if image_ready {
            let _ = writeln!(o, "  Release page: {}", v.download_url);
        } else {
            let _ = writeln!(o, "  Download it from {}", v.download_url);
        }
        if let Some(u) = &v.notes_url {
            let _ = writeln!(o, "  Release notes: {u}");
        }
        if !v.files.is_empty() {
            if image_ready {
                let _ = writeln!(o, "  Release checksums (SHA-256):");
            } else {
                let _ =
                    writeln!(o, "  Check your download's checksum (SHA-256) against this list before you install it:");
            }
            let w = v.files.iter().map(|f| f.name.len()).max().unwrap_or(0);
            for f in &v.files {
                let _ = writeln!(o, "    {:<w$}  {}", f.name, f.sha256);
            }
        }
        // With automatic updates on, their own line says what happens,
        // the check off included.
        if image_ready || v.auto.as_ref().is_some_and(|a| a.on) || restart.is_some() {
            let _ = writeln!(o, "  The update keeps your key, authorization and history.");
        } else {
            let _ =
                writeln!(o, "  Nothing installs by itself, and the update keeps your key, authorization and history.");
        }
    }
    // An urgent release the updater went back from, or is busy with the
    // release before: said under it already.
    let said =
        ((went_back(v, horizon, now) || busy(v).is_some()) && v.newer && v.severity.as_deref() == Some("urgent"))
            || restart.is_some_and(|_| v.auto.as_ref().is_some_and(|a| !a.on));
    if let Some(line) = auto_line(v, horizon, now).filter(|_| !said) {
        let _ = writeln!(o, "{line}");
    }
    // Update now's download under way, unless the line above says it.
    let by_itself = v.auto.as_ref().is_some_and(|a| a.on && a.state == node_api::status::AUTO_DOWNLOADING);
    if let Some(d) = v.download.as_ref().filter(|d| d.state == node_api::status::FetchState::Downloading && !by_itself)
    {
        let _ = match d.progress_words(now) {
            Some(p) => writeln!(o, "Downloading {}: {p}.", d.version),
            None => writeln!(o, "Downloading {}.", d.version),
        };
    }
    // This build's fork horizon: nothing until 48 hours before it, and only
    // with a newer release listed; then the node's alert's words, in place
    // of the list's deadline, as the node and validator status give one
    // (owner, rc.25: never a date-first line).
    let horizon_says = node_api::updates::horizon_alert(v, horizon, now);
    if let Some(d) = v.deadline_unix.filter(|_| horizon_says.is_none()) {
        let day = node::updates::day_words(d);
        let reason = v.deadline_reason.as_deref().map(|r| format!(" {r}")).unwrap_or_default();
        if now >= d {
            let _ = writeln!(o, "This release has not been supported since {day}.{reason}");
        } else if v.installs_by_itself() || went_back(v, horizon, now) || busy(v).is_some() {
            // No hand step: the auto line says when, or why not.
            let _ = writeln!(o, "The release list asks for a newer release before {day}.{reason}");
        } else {
            let _ = writeln!(o, "Install a newer release before {day}.{reason}");
        }
    }
    if let Some(line) = horizon_says {
        let _ = writeln!(o, "{line}");
    }
    if let Some(e) = &v.error {
        let _ = writeln!(o, "Couldn't check for updates: {e}.");
        let again = if v.check { " It tries again within the hour." } else { "" };
        let _ = writeln!(o, "  This validator keeps working.{again}");
    } else if v.state == UpdateVerdict::Unknown {
        let _ = writeln!(o, "No release list yet. The first check runs a minute or two after the validator starts.");
    }
    if !v.check {
        let _ = writeln!(
            o,
            "The check of 6529.io is off ([update] check = false). Other validators still pass new release lists on."
        );
    }
    o
}

/// Says in the log, when a list is held, that its `rule_starts` didn't
/// read and the list is read without them (`releases::feed::
/// rule_starts_error`): the rest of it, urgent releases and unsafe versions
/// among them, counts as ever. Once a list: each list is held once.
fn rule_starts_said(h: &Held) {
    if let Some(why) = releases::feed::rule_starts_error(&h.json) {
        tracing::warn!(
            sequence = h.feed.sequence,
            "release list {}: its rule_starts don't read, so this validator reads the list without them: {why}",
            h.feed.sequence
        );
    }
}

/// Says in the log, when a list is held, that its `content` doesn't read
/// and the list is read without it (`releases::feed::content_error`): the
/// rest of it counts as ever. Once a list: each list is held once.
fn content_said(h: &Held) {
    if let Some(why) = releases::feed::content_error(&h.json) {
        tracing::warn!(
            sequence = h.feed.sequence,
            "release list {}: its content doesn't read, so this validator reads the list without it: {why}",
            h.feed.sequence
        );
    }
}

/// Says in the log, when a list is held, that its post-quantum co-signature
/// verified, and with which key (`releases::pq`): a list is held only when
/// it does. Once a list: each list is held once.
fn pq_said(h: &Held, trust: releases::Trust<'_>) {
    let pq = releases::pq::check(&h.json, trust.pq);
    tracing::info!(sequence = h.feed.sequence, "release list {}: {}", h.feed.sequence, pq.words());
}

/// `validator update check`.
///
/// # Errors
///
/// The check could not be made (exit 1), or usage.
pub fn run_check(p: &Parsed) -> Res<()> {
    if let Some(file) = p.get("--feed") {
        if p.has("--unsigned") {
            return check_unsigned(p, std::path::Path::new(file));
        }
        return check_file(p, std::path::Path::new(file));
    }
    if p.has("--require-pq") {
        return Err(Fail::usage("--require-pq checks a list file: use it with --feed FILE"));
    }
    if p.has("--unsigned") {
        return Err(Fail::usage("--unsigned checks a list file: use it with --feed FILE"));
    }
    let data = common::found_data_dir(p);
    let mut here = false;
    let view = match crate::api_client::Api::from_data_dir(&data) {
        Ok(api) => {
            match api.with_timeout(Duration::from_secs(150)).control(&node_api::status::ControlCommand::CheckUpdates) {
                Ok(node_api::status::ControlReply::Update { update }) => *update,
                Ok(other) => {
                    return Err(Fail::failed(format!("the running validator gave an unexpected answer: {other:?}")))
                }
                Err(crate::api_client::ApiError::NotRunning(_)) => {
                    here = true;
                    check_here(&data)?
                }
                Err(e) => return Err(Fail::failed(e.to_string())),
            }
        }
        Err(_) => {
            here = true;
            check_here(&data)?
        }
    };
    if let Some(warning) = &view.warning {
        eprintln!("Warning: {warning}");
    }
    if p.has("--json") {
        common::print_json(&view);
    } else {
        // Checked here, with no validator running: an install that updates
        // by itself says what config.toml holds, never "Nothing installs".
        let mut shown = view.clone();
        if here && shown.auto.is_none() && updates_by_itself() {
            let on = common::load(&data, None).is_ok_and(|l| l.config.update_auto);
            let state = if on { String::new() } else { node_api::status::AUTO_OFF.to_string() };
            shown.auto = Some(node_api::status::AutoView { on, state, ..Default::default() });
        }
        // The fork horizon in force on this release's schedule.
        let horizon = common::load(&data, None)
            .ok()
            .filter(|l| l.config.config.network == node_api::config::NetworkChoice::Mainnet)
            .map(|_| node::eth_horizon::of_release(common::unix_now()));
        // Paused: no vote to wait for, and signing stays as the holder
        // left it (the running validator's status says).
        let paused = crate::status::snapshot(&data).is_ok_and(|(s, _)| s.signing_paused);
        print!("{}", words(&shown, horizon, common::unix_now(), paused));
    }
    if view.error.is_some() && view.state == UpdateVerdict::Unknown {
        return Err(Fail { code: crate::cli::exit::FAILED, msg: String::new() });
    }
    Ok(())
}

/// `UpdateView::auto`'s `waiting_for` in a sentence, as the Update page
/// says it: the node gives why the install waits as a phrase ("After
/// today's vote.") or as a sentence.
fn auto_waits(w: Option<&str>) -> String {
    let t = w.map(str::trim).filter(|t| !t.is_empty());
    let Some(t) = t else { return node_api::install::VOTE_WAIT.into() };
    let first = t.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    let said = if ["after", "once", "when", "until", "before", "at"].contains(&first.as_str()) {
        let mut c = t.chars();
        let head = c.next().map(|f| f.to_lowercase().collect::<String>()).unwrap_or_default();
        format!("It installs by itself {head}{}", c.as_str())
    } else {
        t.to_string()
    };
    if said.ends_with(['.', '!', '?']) {
        said
    } else {
        format!("{said}.")
    }
}

/// Automatic updates in one line (`UpdateView::auto`, docs/releases-feed.md
/// section 10), as the Update page says it: off, or what happens next.
/// `None`: this install doesn't update by itself.
///
/// `horizon` as [`words`] takes it.
pub fn auto_line(v: &UpdateView, horizon: Option<u64>, now: u64) -> Option<String> {
    use node_api::status::{
        AUTO_BLOCKED, AUTO_BY_HAND, AUTO_DOWNLOADING, AUTO_FAILED, AUTO_INSTALLING, AUTO_READY, AUTO_ROLLED_BACK,
        AUTO_WAITING,
    };
    let a = v.auto.as_ref()?;
    let latest = v.latest.as_deref().unwrap_or("the newest release");
    if v.install.as_deref() == Some("appimage") {
        if let Some((line, _)) = v.restart_step() {
            return Some(line);
        }
        if a.state == AUTO_BLOCKED {
            return a.blocked.clone();
        }
        if a.on && v.check && a.state == AUTO_READY {
            return Some(format!(
                "{latest} is downloaded. The validator waits for a safe time to replace this AppImage."
            ));
        }
        if a.on && v.check && !v.newer {
            return Some("Automatic updates replace this AppImage. Stop the validator when it is safe and reopen the file to run a new release.".into());
        }
    }
    if !a.on || !v.check {
        // Turned off (the switch, or the check) with Windows' restart still
        // to come: Windows finishes it all the same, the install or the way
        // back.
        let off = if a.on { "The check of 6529.io is off." } else { "Automatic updates are off." };
        if let Some(to) = a.waiting_for.as_deref().and_then(node_api::sm::auto::restart_for).filter(|t| *t != v.current)
        {
            return Some(format!("{off} {to} is installed. Restart Windows to finish installing it."));
        }
        if let Some(from) = a.waiting_for.as_deref().and_then(|w| w.strip_prefix(node_api::sm::auto::BACK_RESTART_WAIT))
        {
            return Some(format!(
                "{off} {} didn't run properly. Windows goes back to {} at its next restart.",
                v.current,
                from.trim_end_matches('.')
            ));
        }
    }
    if !a.on {
        return Some("Automatic updates are off. validator update auto on turns them on.".into());
    }
    if !v.check {
        return Some(
            "Automatic updates are on, but nothing installs by itself while the check of 6529.io is off.".into(),
        );
    }
    Some(match a.state.as_str() {
        // No validator running to say where it is.
        "" => "Automatic updates are on. The validator isn't running, so it downloads nothing now.".into(),
        // The last try didn't work: why, and the next one, as the page says.
        AUTO_WAITING if a.last_error.is_some() => format!(
            "Automatic updates: the last download didn't work: {}. {}",
            a.last_error.as_deref().unwrap_or_default().trim_end_matches('.'),
            match a.download_at {
                Some(t) => format!("Next try about {}.", common::when_of(t, now)),
                None => "It tries again within two hours.".into(),
            }
        ),
        AUTO_WAITING => match a.download_at {
            Some(t) => format!(
                "Automatic updates: this validator downloads {latest} by itself at about {}.",
                common::when_of(t, now)
            ),
            None => format!(
                "Automatic updates: this validator downloads {latest} by itself within 30 minutes, or after the \
                 day's vote if the vote is near."
            ),
        },
        AUTO_DOWNLOADING => match v.download.as_ref().and_then(|d| d.progress_words(now)) {
            Some(p) => format!("Automatic updates: this validator is downloading {latest} by itself, {p}."),
            None => format!("Automatic updates: this validator is downloading {latest} by itself."),
        },
        AUTO_READY => {
            format!("Automatic updates: {latest} is downloaded and checked. {}", auto_waits(a.waiting_for.as_deref()))
        }
        AUTO_INSTALLING if a.waiting_for.as_deref().and_then(node_api::sm::auto::restart_for).is_some() => {
            let to = a.waiting_for.as_deref().and_then(node_api::sm::auto::restart_for).unwrap_or(latest);
            format!("Automatic updates: restart Windows to finish installing {to}.")
        }
        // Windows finishes going back at its restart: the release that
        // didn't run properly runs until then.
        AUTO_INSTALLING
            if a.waiting_for.as_deref().is_some_and(|w| w.starts_with(node_api::sm::auto::BACK_RESTART_WAIT)) =>
        {
            format!(
                "Automatic updates: {} didn't run properly. {}",
                v.current,
                a.waiting_for.as_deref().unwrap_or_default()
            )
        }
        // The updater's own sentence, such as its way back.
        AUTO_INSTALLING if a.waiting_for.is_some() => {
            format!("Automatic updates: {}", mid_line(a.waiting_for.as_deref().unwrap_or_default()))
        }
        // The release just installed runs: the updater watches it.
        AUTO_INSTALLING if !v.newer => format!(
            "Automatic updates: this validator checks that {} runs properly. The check takes up to 10 minutes.",
            v.current
        ),
        AUTO_INSTALLING => {
            format!("Automatic updates: this validator is installing {latest} now, and then restarts on it.")
        }
        // "Automatic updates: the updater ...", never "Automatic updates: the
        // automatic updater ...".
        AUTO_BLOCKED => {
            let line = mid_line(a.blocked.as_deref().unwrap_or("this validator can't install updates by itself here."));
            match line.strip_prefix("the automatic updater ") {
                Some(rest) => format!("Automatic updates: the updater {rest}"),
                None => format!("Automatic updates: {line}"),
            }
        }
        // A newer release with nothing scheduled: one the updater went back
        // from or couldn't install, which it doesn't try again while the
        // list offers that same file, or one the holder went back from by
        // hand.
        // Why, for as long as it doesn't (`refused`); from a node before it,
        // the last result while the page shows it.
        _ if v.newer => match a
            .refused
            .as_ref()
            .filter(|r| r.version == latest)
            .map(|r| r.why.as_str())
            .or_else(|| a.last.as_ref().filter(|l| l.to == latest).map(|l| l.outcome.as_str()))
        {
            Some(node_api::status::AUTO_REINSTALLED) => {
                format!("Automatic updates are on, but {}", lower_first(&node_api::status::reinstalled_words(latest)))
            }
            Some(AUTO_BY_HAND) => format!(
                "Automatic updates are on, but you went back from {latest}, so it doesn't install by itself. Update \
                 now, on the page, installs it by hand."
            ),
            // Until this release no longer signs: the next release installs.
            Some(AUTO_ROLLED_BACK) if v.unsafe_reason.is_none() && signs_on(v, horizon, now) => {
                format!("Automatic updates are on, but {}", lower_first(&node_api::status::went_back_words(latest)))
            }
            Some(AUTO_ROLLED_BACK) => format!(
                "Automatic updates are on, but this validator went back from {latest}, so it doesn't install it by \
                 itself. Update now, on the page, installs it by hand."
            ),
            Some(AUTO_FAILED) => format!(
                "Automatic updates are on, but {latest} didn't install here, so this validator doesn't try it again by \
                 itself."
            ),
            // Listed unsafe itself: never installed, in the list's words.
            _ if v.latest_unsafe.is_some() => format!(
                "Automatic updates are on, but 6529's list marks {latest} as unsafe, so it isn't installed. {}",
                sentence_of(v.latest_unsafe.as_deref().unwrap_or_default())
            ),
            _ if v.install_file.is_none() => format!(
                "Automatic updates are on, but 6529's list has no file of {latest} for this computer, so it doesn't \
                 install by itself."
            ),
            _ => format!(
                "Automatic updates are on, but {latest} doesn't install by itself here. Update now, on the page, \
                 installs it by hand."
            ),
        },
        // After an automatic install, while that release runs: the vote
        // that checks it, and about when.
        _ => match a.vote_check.as_ref().filter(|c| c.version == v.current) {
            Some(c) => format!(
                "Automatic updates: {} is installed. {}{}.",
                c.version,
                node_api::sm::auto::VOTE_CHECK,
                common::when_of(c.at_unix, now)
            ),
            None => {
                "Automatic updates are on: 6529's signed releases install by themselves, after the day's vote.".into()
            }
        },
    })
}

/// The updater went back from the newer release here, and this release
/// still signs: the next release installs by itself, and the holder has no
/// step (views.js autoWentBack).
fn went_back(v: &UpdateView, horizon: Option<u64>, now: u64) -> bool {
    v.went_back() && signs_on(v, horizon, now)
}

/// Past `horizon` at `now`: this release makes no daily signatures (it
/// stops following the chain at the block that applies the horizon's day,
/// and may vote until then). Only the horizon does that; the list's
/// deadline stops nothing.
pub fn stopped(horizon: Option<u64>, now: u64) -> bool {
    horizon.is_some_and(|h| now >= h)
}

/// Neither date has passed at `now`: the list's deadline nor `horizon`,
/// this release's last day of reading Ethereum, as `validator status`, the
/// page and the node's alerts take it. Past either, Update now is the
/// step. Only the horizon stops the daily signatures; the list's deadline
/// stops nothing (rc.25). The horizon counts here though it has no note of
/// its own until 48 hours before it.
fn signs_on(v: &UpdateView, horizon: Option<u64>, now: u64) -> bool {
    [v.deadline_unix, horizon].into_iter().flatten().min().is_none_or(|d| now < d)
}

/// The updater's sentence while it goes back, or checks the release
/// before, with a newer release listed (`UpdateView::busy_else`); not
/// Windows' restart to finish going back, which is a step.
fn busy(v: &UpdateView) -> Option<&str> {
    let w = v.auto.as_ref().filter(|a| a.on && v.newer && v.check && v.busy_else())?.waiting_for.as_deref()?;
    (!w.starts_with(node_api::sm::auto::BACK_RESTART_WAIT)).then_some(w)
}

/// The newer release is downloaded and checked, and the updater hasn't run
/// here for an hour (`node_api::install::NO_UPDATER`).
fn stalled(v: &UpdateView) -> bool {
    v.newer
        && v.check
        && v.auto.as_ref().is_some_and(|a| {
            a.on && a.state == node_api::status::AUTO_READY
                && a.waiting_for.as_deref() == Some(node_api::install::NO_UPDATER)
        })
}

/// A sentence after "Automatic updates: ": its first letter lower case,
/// unless its first word is a name (Windows, Linux, Tor).
fn mid_line(t: &str) -> String {
    let first = t.split_whitespace().next().unwrap_or("");
    if ["Windows", "Linux", "Tor"].contains(&first.trim_end_matches(|c: char| !c.is_alphanumeric())) {
        return t.to_string();
    }
    lower_first(t)
}

/// The list's own words as a sentence: a capital first, a full stop last.
fn sentence_of(t: &str) -> String {
    let t = t.trim();
    let mut c = t.chars();
    let s = c.next().map(|f| format!("{}{}", f.to_uppercase(), c.as_str())).unwrap_or_default();
    if s.is_empty() || s.ends_with(['.', '!', '?']) {
        s
    } else {
        format!("{s}.")
    }
}

/// `t` with its first letter lower case.
fn lower_first(t: &str) -> String {
    let mut c = t.chars();
    c.next().map(|f| format!("{}{}", f.to_lowercase(), c.as_str())).unwrap_or_default()
}

/// What a newer release that installs by itself does, in the sentence the
/// page gives in place of a step (views.js autoSays).
///
/// `passed`: past the list's deadline or the horizon, so Update now is the
/// faster way (also when listed unsafe); `stopped`: past the horizon,
/// which alone stops the daily signatures, so the words say it makes none;
/// `paused`: signing is paused, so no duty waits and it stays paused.
pub fn auto_says(v: &UpdateView, passed: bool, stopped: bool, paused: bool) -> String {
    let latest = v.latest.as_deref().unwrap_or("the newest release");
    let a = v.auto.as_ref();
    if a.is_some_and(|a| a.state == node_api::status::AUTO_INSTALLING) {
        if let Some(to) = a.and_then(|a| a.waiting_for.as_deref()).and_then(node_api::sm::auto::restart_for) {
            return format!("Restart Windows to finish installing {to}.");
        }
        return format!("This validator is installing {latest} by itself now.");
    }
    if paused {
        // Within 15 minutes only once it is downloaded and checked.
        let when = if a.is_some_and(|a| a.state == node_api::status::AUTO_READY) {
            "within 15 minutes"
        } else {
            "once it's downloaded"
        };
        // Past the date the node counts it as needing you: the step.
        let now = if passed { " Update now on the page installs it." } else { "" };
        return format!(
            "This validator installs {latest} by itself {when}. Signing stays paused until you run validator \
             resume.{now}"
        );
    }
    let until = if stopped { "makes no daily signatures" } else { "keeps signing" };
    // Past the horizon no day's vote comes to wait for, nor once the update
    // comes first: past the list's deadline (`passed`), or the chain
    // stopped as this release is too old (UpdateView::vote_first, 0.31.1).
    let after = if stopped || passed || v.release_too_old { "" } else { ", after the day's vote" };
    let said = format!("This validator installs {latest} by itself{after}. Until then {} {until}.", v.current);
    if passed || v.unsafe_reason.is_some() {
        return format!("{said} Update now on the page installs it.");
    }
    said
}

/// The updater's last line, read from its own folder while the page would
/// show it (3 days, unless closed): for `validator update auto` and
/// `validator status` when no validator runs to say it.
pub fn updater_line_here(data: &node_api::DataDir, now: u64) -> Option<String> {
    updater_line_in(&node_api::install::updater_dir_here(install_here()?)?, data, now)
}

/// The release Windows' restart finishes, from the updater's last status
/// in its own folder, while that restart is still to come.
fn updater_restart_here() -> Option<String> {
    let s = crate::autodl::Updater::read(&node_api::install::updater_dir_here(install_here()?)?).status?;
    let to = s.waiting_for.as_deref().and_then(node_api::sm::auto::restart_for)?;
    (to != node_api::RELEASE).then(|| to.to_string())
}

/// What blocks the updater here, from its last status in its own folder.
fn updater_blocked_here() -> Option<String> {
    let s = crate::autodl::Updater::read(&node_api::install::updater_dir_here(install_here()?)?).status?;
    (s.shown == node_api::sm::auto::Shown::Blocked).then_some(s.blocked).flatten()
}

/// [`updater_line_here`] with the updater's folder `dir`.
pub fn updater_line_in(dir: &std::path::Path, data: &node_api::DataDir, now: u64) -> Option<String> {
    // The last status a validator here wrote, if it can be read, and when
    // by the wall clock (the file's time; the status's own time is the
    // protocol's, which a test network runs fast): a line its run hid
    // stays hidden.
    let path = data.status_file();
    let last =
        std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<node_api::status::StatusSnapshot>(&b).ok());
    let written = std::fs::metadata(&path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs());
    updater_result_in(dir, data, now)
        .filter(|r| !last.as_ref().zip(written).is_some_and(|(l, w)| hidden_by_last_run(r, l, w)))
        .map(|r| r.line)
}

/// The updater's last result in `dir` while the page would show it: not
/// closed, and less than three days old.
fn updater_result_in(
    dir: &std::path::Path,
    data: &node_api::DataDir,
    now: u64,
) -> Option<node_api::install::UpdaterResult> {
    let r = crate::autodl::Updater::read(dir).result?;
    let seen = crate::autodl::Kept::read(&data.update()).seen_result_at;
    (now.saturating_sub(r.at_unix) < crate::autodl::LAST_SHOWN && seen.is_none_or(|s| r.at_unix > s)).then_some(r)
}

/// How long after the updater's result a run's status surely held it, an
/// upper bound: the run reads the updater's files again as soon as they
/// change, and at most [`AUTO_EVERY`] later; the node writes its status
/// every 10 seconds.
const SEEN_AFTER: u64 = 2 * AUTO_EVERY.as_secs() + 10;

/// Whether `last`, a stopped validator's last status, written at `written`
/// (Unix seconds, wall clock), hid the updater's result `r`: written well
/// after it, with no line shown. That run's page didn't show it (it hid it,
/// [`crate::autodl::outdated_failure`], or couldn't read the updater's
/// folder; closed and expired lines are left out here already), and
/// `validator status` says no more than that page did.
fn hidden_by_last_run(
    r: &node_api::install::UpdaterResult,
    last: &node_api::status::StatusSnapshot,
    written: u64,
) -> bool {
    last.update.as_ref().and_then(|u| u.auto.as_ref()).is_some_and(|a| a.last.is_none())
        && r.at_unix.saturating_add(SEEN_AFTER) <= written
}

/// The updater's last result, while the page shows it, when it is one the
/// holder must hear of: the release went back, or didn't install. For
/// `validator status`.
pub fn auto_warning(v: &UpdateView) -> Option<&str> {
    use node_api::status::{AUTO_FAILED, AUTO_ROLLED_BACK};
    let last = v.auto.as_ref()?.last.as_ref()?;
    [AUTO_ROLLED_BACK, AUTO_FAILED].contains(&last.outcome.as_str()).then_some(last.line.as_str())
}

/// `validator update auto --json`: one shape, with a running validator or
/// without one.
#[derive(serde::Serialize)]
struct AutoJson {
    /// `[update] auto`, as config.toml holds it.
    on: bool,
    /// A validator answered.
    running: bool,
    /// This install updates by itself: the running validator's
    /// `update.auto` is set, or, without one, this program is a release
    /// the .msi, the Mac app or the .deb installed.
    updates_by_itself: bool,
    /// The running validator's `update.auto`.
    auto: Option<node_api::status::AutoView>,
}

/// `validator update auto [on|off]`: the state, or the switch. The running
/// validator takes the switch at once (`configure` with `update_auto`, as
/// Settings › About sends it); without one, config.toml is changed, as
/// the node changes it, and read at the next start.
///
/// # Errors
///
/// A word other than on or off (usage), or the setting couldn't be read
/// or saved (exit 1).
pub fn run_auto(p: &Parsed) -> Res<()> {
    use crate::api_client::{Api, ApiError};
    use crate::status::Source;
    let set = match p.positional.first().map(String::as_str) {
        None => None,
        Some("on") => Some(true),
        Some("off") => Some(false),
        Some(other) => return Err(Fail::usage(format!("{other} is neither on nor off"))),
    };
    let data = common::found_data_dir(p);
    let word = match set {
        Some(true) => "update auto on",
        Some(false) => "update auto off",
        None => "update auto",
    };
    common::readable(&data, word, &[data.config()])?;
    // Only "nothing answers" means no page: any other trouble with
    // run/api.json is said, never taken for a stopped validator.
    let api = match Api::from_data_dir(&data) {
        Ok(a) => Some(a.with_timeout(Duration::from_secs(30))),
        Err(ApiError::NotRunning(_)) => None,
        Err(e) => return Err(Fail::failed(e.to_string())),
    };
    // The running validator took the switch at once.
    let mut taken = false;
    if let Some(on) = set {
        let command: node_api::status::ControlCommand =
            serde_json::from_value(serde_json::json!({ "command": "configure", "update_auto": on }))
                .map_err(|e| Fail::failed(e.to_string()))?;
        taken = match api.as_ref().map(|a| a.control(&command)) {
            Some(Ok(_)) => true,
            Some(Err(ApiError::NotRunning(_))) | None => false,
            Some(Err(e)) => return Err(Fail::failed(e.to_string())),
        };
        if !taken {
            let patch = node::api::ConfigPatch { update_auto: Some(on), ..node::api::ConfigPatch::default() };
            node::api::configure(&data.config(), &patch).map_err(|e| {
                let why = match e {
                    node_api::ports::ControlError::Invalid(m) | node_api::ports::ControlError::Refused(m) => m,
                    node_api::ports::ControlError::NotYet(w) => w.to_string(),
                };
                Fail::failed(format!("couldn't save the setting in {}: {why}", data.config().display()))
            })?;
        }
    }
    // Where the validator is: its page's status, or, running without its
    // page (validator run --no-ui), the status file it keeps writing. A
    // status that can't be read after the switch was taken changes nothing.
    let (view, running, no_page) = match crate::status::snapshot(&data) {
        Ok((s, Source::Live)) => (s.update, true, false),
        Ok((s, Source::NoApi { .. })) => (s.update, true, true),
        _ => (None, taken, false),
    };
    let config = common::load(&data, None)?.config;
    let here =
        if running && view.is_some() { view.as_ref().is_some_and(|v| v.auto.is_some()) } else { updates_by_itself() };
    if p.has("--json") {
        let auto = view.as_ref().and_then(|v| v.auto.clone());
        common::print_json(&AutoJson { on: config.update_auto, running, updates_by_itself: here, auto });
        return Ok(());
    }
    if !here {
        if set.is_some() {
            println!("Saved. This install updates by hand, so the setting changes nothing here.");
        } else {
            println!("{BY_HAND}");
        }
        return Ok(());
    }
    let now = common::unix_now();
    if let Some(on) = set {
        // Nothing installs while the check is off: that is all there is to say.
        if on && !config.update_check {
            println!("Saved. Updates can't install by themselves while the check of 6529.io is off ([update] check).");
            return Ok(());
        }
        println!(
            "{}",
            // Off is in effect at once: the updater reads config.toml on
            // every run.
            match (on, taken, no_page) {
                // What blocks the updater: the running validator says it (its
                // folder may be closed to this account on Windows), else the
                // updater's own status.
                (true, true, _) => match view
                    .as_ref()
                    .and_then(|v| v.auto.as_ref())
                    .and_then(|a| a.blocked.clone())
                    .or_else(updater_blocked_here)
                {
                    Some(why) => format!("Automatic updates are on. {why}"),
                    None => "Automatic updates are on.".into(),
                },
                // Windows still finishes an install at its restart.
                (false, true, _) => match view.as_ref().and_then(|v| {
                    v.auto
                        .as_ref()
                        .and_then(|a| a.waiting_for.as_deref())
                        .and_then(node_api::sm::auto::restart_for)
                        .filter(|t| *t != v.current)
                        .map(str::to_string)
                }) {
                    Some(to) => format!(
                        "You now install each update yourself. {to} is installed. Restart Windows to finish installing \
                         it."
                    ),
                    None => {
                        "You now install each update yourself. validator update check says when one is out.".into()
                    }
                },
                (true, false, true) => {
                    "Saved in config.toml. The validator runs without its page, so it takes the change when it \
                     restarts."
                        .into()
                }
                (true, false, false) => {
                    // What blocks the updater, from its own last status.
                    match updater_blocked_here() {
                        Some(why) => format!("Saved in config.toml. {why}"),
                        None => "Saved in config.toml. Updates install by themselves once the validator starts.".into(),
                    }
                }
                // Windows' restart still to come for an install: Windows
                // finishes it all the same.
                (false, false, _) => match updater_restart_here() {
                    Some(to) => format!(
                        "Saved in config.toml. Nothing more installs by itself. {to} is installed. Restart Windows to \
                         finish installing it."
                    ),
                    None => "Saved in config.toml. Nothing installs by itself from now on.".to_string(),
                },
            }
        );
        return Ok(());
    }
    if let Some(v) = &view {
        let horizon = (config.config.network == node_api::config::NetworkChoice::Mainnet)
            .then(|| node::eth_horizon::of_release(now));
        println!("{}", auto_line(v, horizon, now).unwrap_or_else(|| BY_HAND.to_string()));
        // The updater's last result, until it is closed on the page.
        if let Some(last) = v.auto.as_ref().and_then(|a| a.last.as_ref()) {
            println!("{}", last.line);
        }
        return Ok(());
    }
    println!(
        "Automatic updates are {} in config.toml.{} The validator isn't running, so it downloads nothing now.",
        if config.update_auto { "on" } else { "off" },
        if config.update_auto && !config.update_check {
            " Nothing installs by itself while the check of 6529.io is off ([update] check)."
        } else {
            ""
        }
    );
    // What the updater did last, which no validator is running to say.
    if let Some(line) = updater_line_here(&data, now) {
        println!("{line}");
    }
    Ok(())
}

/// What `validator update auto` says where the install updates by hand.
const BY_HAND: &str = "This validator doesn't install updates by itself. A development build, an archive unpacked \
                       by hand, a shared AppImage and a Mac set up in Terminal update by hand.";

/// Whether this program updates by itself where it is installed, as the
/// running validator decides it (`UpdateView::auto` set): a release build
/// the .msi, the Mac app or the .deb installed. For `validator update
/// auto` without a running validator.
fn updates_by_itself() -> bool {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if crate::software::software_id().1 == crate::software::Kind::Release
        && node_api::install::UPDATE_NOW
        && appimage::path().is_some()
    {
        return true;
    }
    install_here().is_some()
}

/// This program's install kind, as `validator run` decides it (run.rs
/// update_checker): a release build the .msi, the Mac app or the .deb
/// installed; `None` where it updates by hand.
fn install_here() -> Option<Install> {
    let release = crate::software::software_id().1 == crate::software::Kind::Release;
    if !(release && node_api::install::UPDATE_NOW) {
        return None;
    }
    std::env::current_exe().ok().and_then(|p| Install::of(std::env::consts::OS, std::env::consts::ARCH, &p))
}

/// `validator update notes [VERSION]`: a release's full notes, as this data
/// directory keeps them, checked again against its held list. Offline.
///
/// # Errors
///
/// No list is kept here, or it offers no such release (exit 1).
pub fn run_notes(p: &Parsed) -> Res<()> {
    let data = common::found_data_dir(p);
    // The running validator first: it knows why a fetch failed. Without
    // one, the data folder, offline.
    let running = crate::api_client::Api::from_data_dir(&data)
        .ok()
        .and_then(|api| api.with_timeout(Duration::from_secs(20)).get_json::<ReleasesView>("/api/v1/releases").ok());
    let asked_node = running.is_some();
    let view = match running {
        Some(v) => v,
        None => notes_here(&data)?,
    };
    let wanted = p.positional.first().map(String::as_str);
    let Some(r) = (match wanted {
        Some(v) => view.releases.iter().find(|r| r.version == v),
        None => view.releases.first(),
    }) else {
        return Err(Fail::failed(match (wanted, view.sequence) {
            (_, None) => "This validator holds no release list yet. It asks 6529.io for one 15 to 75 seconds after \
                          it starts, then once an hour."
                .to_string(),
            (Some(v), Some(_)) => format!("6529's release list offers no release {v} to this validator"),
            (None, Some(_)) => "6529's release list offers no release to this validator".to_string(),
        }));
    };
    if p.has("--json") {
        common::print_json(r);
    } else {
        print!("{}", notes_words(r, asked_node));
    }
    Ok(())
}

/// One release's notes as `validator update notes` prints them: the full
/// notes as written, or the summary and why. `running`: the words came
/// from the running validator, not from the data folder.
pub fn notes_words(r: &node_api::status::ReleaseNotesView, running: bool) -> String {
    use node_api::status::{NOTES_FAILED, NOTES_NONE, NOTES_OFF};
    if let Some(t) = &r.text {
        let mut out = t.clone();
        if !out.ends_with('\n') {
            out.push('\n');
        }
        return out;
    }
    let mut o = format!("{} ({})\n\n{}\n\n", r.version, r.date, r.summary.trim_end());
    let why = match r.full.as_str() {
        NOTES_NONE => "6529's release list gives no full notes for it.".to_string(),
        NOTES_OFF => "The full notes aren't kept, because the check for new releases is off.".to_string(),
        NOTES_FAILED => match &r.why {
            Some(why) => format!("Couldn't get the full notes: {why}."),
            None => "Couldn't get the full notes.".to_string(),
        },
        _ if running => "The full notes aren't kept yet. The validator fetches them after its next check.".to_string(),
        _ => {
            "The full notes aren't kept yet. The validator fetches them after its next check, once it runs.".to_string()
        }
    };
    o.push_str(&why);
    o.push('\n');
    if let Some(u) = &r.notes_url {
        o.push_str(&format!("Release notes: {u}\n"));
    }
    o
}

/// The releases this data directory's held list offers to this build, with
/// the notes kept beside it. Reads only: nothing is fetched or written.
fn notes_here(data: &node_api::DataDir) -> Res<ReleasesView> {
    let dir = data.update();
    let bytes = std::fs::read(dir.join(HELD_FILE)).map_err(|e| {
        Fail::failed(if e.kind() == std::io::ErrorKind::NotFound {
            format!(
                "This validator holds no release list yet. Once it runs, it asks 6529.io for one 15 to 75 seconds \
                 after it starts, then once an hour (looked in {}).",
                dir.display()
            )
        } else {
            format!("the release list kept in {} can't be read: {e}", dir.display())
        })
    })?;
    let held = releases::envelope::decode(&bytes)
        .and_then(|(j, s)| Held::verify_at(j, s, releases::TRUSTED, wall_now()))
        .map_err(|e| {
            Fail::failed(format!("the release list kept in {} can't be used: {}", dir.display(), feed_words(&e)))
        })?;
    let (software_id, kind) = crate::software::software_id();
    let a = assess(
        &held.feed,
        &Build {
            software_id: (kind == crate::software::Kind::Release).then_some(software_id),
            version: node_api::RELEASE,
        },
    );
    let config = common::load(data, None).ok();
    let check = config.is_none_or(|c| c.config.update_check);
    Ok(Notes::new(&dir).view(Some(&held.feed), &a.current, a.listed, &a.channel, check))
}

/// The check without a running node: this data directory's settings, its
/// Tor client when `tor.fetches` is on, its held list as the floor.
fn check_here(data: &node_api::DataDir) -> Res<UpdateView> {
    let config = if data.config().exists() {
        common::load(data, None)?.config
    } else {
        // An empty file: a home validator on mainnet, Tor on.
        node_api::Config::parse("").and_then(|c| c.validate()).map_err(Fail::usage)?
    };
    let policy = crate::run::route_policy(&config);
    say_local_feed(&config.update_url);
    let mut fetcher = feed_fetcher(node_outbound::OutboundFetcher::new(policy).with_timeout(FETCH_TIMEOUT));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("update-tor")
        .build()
        .map_err(|e| Fail::failed(format!("the runtime: {e}")))?;
    if config.tor_fetches {
        eprintln!("Connecting to Tor to fetch the release list privately...");
        let tor = {
            let _enter = rt.enter();
            // The bridge lines Tor can use here and their transport, as
            // `validator run` takes them (B139: a line Arti can't read
            // stopped this check too).
            let mut s = p2p::tor::TorSettings::in_dir(data.root().join("tor")).checked_from(data.root());
            let held = node_net::bridges::held::held(&config.config.tor);
            s.bridges = held.lines;
            if let Some(path) = held.program {
                s.pluggable_transports =
                    vec![p2p::tor::PluggableTransport { protocols: held.protocols, path, arguments: vec![] }];
            }
            p2p::tor::Tor::new(&s).map_err(|e| Fail::failed(crate::run::tor_failed(&e)))?
        };
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(300), tor.bootstrap()).await })
            .map_err(|_| Fail::failed("Tor did not connect within 5 minutes; nothing was fetched without it"))?
            .map_err(|e| Fail::failed(format!("Tor did not connect: {e}; nothing was fetched without it")))?;
        fetcher = fetcher.with_tor(node_outbound::TorHttp::new(tor, node_outbound::TorHttpSettings::default()));
    }
    let (software_id, kind) = crate::software::software_id();
    let clock: Arc<dyn Clock> = Arc::new(node_api::SystemClock::new());
    let checker = UpdateChecker::new(Params {
        fetcher: Box::new(fetcher),
        url: config.update_url.clone(),
        dir: data.update(),
        trust: releases::TRUSTED,
        software_id: (kind == crate::software::Kind::Release).then_some(software_id),
        version: node_api::RELEASE.to_string(),
        clock,
        mainnet: config.config.network == node_api::config::NetworkChoice::Mainnet,
        check: config.update_check,
        auto: config.update_auto,
    });
    let view = checker.check();
    rt.shutdown_timeout(Duration::from_secs(2));
    Ok(view)
}

/// `--feed FILE`: checks FILE and FILE.sig offline (what the release
/// procedure runs before it uploads a list), with the keys built into this
/// release.
fn check_file(p: &Parsed, file: &std::path::Path) -> Res<()> {
    check_file_with(p, file, releases::TRUSTED)
}

/// [`check_file`] with `trust`. The list passes only when its signature and
/// its post-quantum co-signature verify (`Held::verify`): a list without a
/// co-signature, or with one that doesn't verify, can't be read or is by a
/// key this release doesn't know, exits 1. `--require-pq` asks for nothing
/// more: the ops scripts pass it, and it stays accepted.
fn check_file_with(p: &Parsed, file: &std::path::Path, trust: releases::Trust<'_>) -> Res<()> {
    let json = std::fs::read(file).map_err(|e| Fail::failed(format!("{}: {e}", file.display())))?;
    let sig_path = PathBuf::from(format!("{}.sig", file.display()));
    let sig = std::fs::read(&sig_path).map_err(|e| Fail::failed(format!("{}: {e}", sig_path.display())))?;
    let now = wall_now();
    let held = Held::verify_at(&json, &sig, trust, now)
        .map_err(|e| Fail::failed(format!("{}: {}", file.display(), feed_words(&e))))?;
    if !releases::assess::fresh_for_install(&held.feed, now) {
        return Err(Fail::failed(format!("{}: the release list is more than 30 days old", file.display())));
    }
    // Reject broken content and rule starts before either output format.
    makers_check(&json).map_err(|why| Fail::failed(format!("{}: {why}", file.display())))?;
    if p.has("--json") {
        common::print_json(&held.feed);
        return Ok(());
    }
    println!(
        "{}: signed by {} on {}, sequence {}.",
        file.display(),
        releases::sig::signed_by(&sig),
        held.feed.published,
        held.feed.sequence
    );
    for r in &held.feed.releases {
        let sev = if r.is_urgent() { ", urgent" } else { "" };
        println!("  {} ({}{sev}, {}), {} files", r.version, r.channel, r.date, r.files.len());
    }
    for r in &held.feed.rule_starts {
        println!("  rule start: chain {}, rule version {} from {}", r.chain, r.rule_version, r.day);
    }
    println!("  {}", releases::pq::check(&json, trust.pq).words());
    Ok(())
}

/// The makers' check of a list's bytes (docs/releases-feed.md section 6): a
/// field validators would read as absent, not refuse the list for, must
/// not go out. `update check --feed` runs it on a signed list, with or
/// without `--json`, and `--unsigned` on a list before it is signed. The
/// signatures are checked apart from it.
///
/// # Errors
///
/// Why the list must not go out.
pub fn makers_check(json: &[u8]) -> Result<(), String> {
    if let Some(why) = releases::feed::rule_starts_error(json) {
        return Err(format!("{why}; validators would read this list without its rule starts"));
    }
    if let Some(why) = releases::feed::content_error(json) {
        return Err(format!("{why}; validators would read this list without its picture map and block list"));
    }
    Ok(())
}

/// `--feed FILE --unsigned`: the list's own rules on FILE's bytes, before
/// they are signed: [`releases::Feed::parse`] and [`makers_check`]. No
/// signature is looked for or checked, 6529's or the post-quantum
/// co-signature, so passing says nothing about who made the list.
fn check_unsigned(p: &Parsed, file: &std::path::Path) -> Res<()> {
    if p.has("--require-pq") {
        return Err(Fail::usage("--unsigned checks no signature: leave out --require-pq"));
    }
    let json = std::fs::read(file).map_err(|e| Fail::failed(format!("{}: {e}", file.display())))?;
    let feed =
        releases::Feed::parse(&json).map_err(|e| Fail::failed(format!("{}: {}", file.display(), feed_words(&e))))?;
    makers_check(&json).map_err(|why| Fail::failed(format!("{}: {why}", file.display())))?;
    if p.has("--json") {
        common::print_json(&feed);
        return Ok(());
    }
    println!(
        "{}: sequence {}, {} releases. Its rules hold; no signature was checked.",
        file.display(),
        feed.sequence,
        feed.releases.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use compare::transport::FetchError;
    use node_api::ManualClock;
    use releases::feed::{Feed, Release, ReleaseFile};

    const SECRET: [u8; 32] = [0x42; 32];

    fn key() -> [u8; 65] {
        keys::eip712::public_key_of_secret(&SECRET).unwrap()
    }

    /// What the tests' checkers trust: [`key`] for the signature, and the
    /// test key for the post-quantum co-signature (`releases::testing`).
    fn trust() -> releases::Trust<'static> {
        static KEYS: std::sync::OnceLock<[[u8; 65]; 1]> = std::sync::OnceLock::new();
        releases::testing::historical_trust(KEYS.get_or_init(|| [key()]))
    }

    fn release(version: &str, channel: &str, n: u8) -> Release {
        Release {
            version: version.into(),
            channel: channel.into(),
            severity: None,
            reason: None,
            date: "2026-11-02".into(),
            commit: "a10aa4e53aa578d58335ba89d258bedd46b5c81f".into(),
            software_id: format!("0x{}", releases::hex(&[n; 32])),
            notes: "Faster joining over Tor.".into(),
            notes_url: Some(format!("https://6529.io/validator/releases#{version}")),
            files: vec![ReleaseFile {
                name: format!("6529-Validator-{version}-x64.msi"),
                size: 31_000_000,
                sha256: releases::hex(&[n; 32]),
            }],
        }
    }

    fn feed(sequence: u64, releases: Vec<Release>) -> Feed {
        Feed {
            format: 1,
            sequence,
            published: "2026-11-02T12:00:00Z".into(),
            download_page: Some("https://6529.io/validator".into()),
            min_supported: None,
            deadline: None,
            deadline_reason: None,
            unsafe_versions: vec![],
            checkpoints: vec![],
            beacon_checkpoint: None,
            backup_duty: None,
            rule_starts: vec![],
            content: None,
            releases,
        }
    }

    /// A list, co-signed with the test key as 6529 co-signs each list
    /// (docs/releases-feed.md 3.5), and its signature by `secret`.
    fn signed(f: &Feed, secret: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        sign_bytes(releases::testing::co_signed(&f.canonical()), secret)
    }

    /// `json`, as it is, and its signature by `secret`.
    fn sign_bytes(json: Vec<u8>, secret: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let sig = keys::eip712::sign_prehash(secret, &releases::digest(&json)).unwrap();
        let addr = keys::eip712::address_of_secret(secret).unwrap().to_string();
        (json, releases::SigFile::new(&addr, &sig).to_bytes())
    }

    /// `json` (a list's canonical bytes) with `member` added last.
    fn with_field(json: &[u8], member: &str) -> Vec<u8> {
        let mut j = json.to_vec();
        j.truncate(j.len() - 2); // the closing brace and line break
        j.extend_from_slice(format!(",{member}}}\n").as_bytes());
        j
    }

    /// The makers' check refuses a list whose content or rule starts a
    /// validator would read as absent, and passes one without them or with
    /// good ones. The mutants "drop the content check" and "drop the rule
    /// starts check" fail here.
    #[test]
    fn the_makers_check_refuses_what_validators_would_read_as_absent() {
        let good = feed(5, vec![release("0.31.13", "stable", 1)]).canonical();
        makers_check(&good).unwrap();
        let part = format!("\"{}\"", releases::content::cid_text(&releases::content::cid_of(b"a map")));
        let pointer = |bytes: u64| {
            format!("{{\"pictures\":{{\"bytes\":{bytes},\"sha256\":\"{}\",\"parts\":[{part}]}}}}", "0".repeat(64))
        };
        makers_check(&with_field(&good, &format!("\"content\":{}", pointer(9)))).unwrap();
        for (name, member) in [
            ("content 7", "\"content\":7".to_string()),
            ("content bytes 0", format!("\"content\":{}", pointer(0))),
            ("rule_starts 7", "\"rule_starts\":7".to_string()),
        ] {
            let why = makers_check(&with_field(&good, &member)).unwrap_err();
            assert!(why.contains("validators would read this list without"), "{name}: {why}");
        }
    }

    /// `update check --feed FILE --unsigned`, the CLI path: no signature
    /// file needed; a broken content fails with or without --json, a good
    /// list passes, and --unsigned asks for --feed and refuses --require-pq.
    #[test]
    fn update_check_unsigned_runs_the_makers_check_before_signing() {
        let d = dir("unsigned");
        std::fs::create_dir_all(&d).unwrap();
        let mut f = feed(5, vec![release("0.31.13", "stable", 1)]);
        f.published = releases::time::format_utc(wall_now());
        let good = f.canonical();
        let (ok, broken) = (d.join("good.json"), d.join("broken.json"));
        std::fs::write(&ok, &good).unwrap();
        std::fs::write(&broken, with_field(&good, "\"content\":7")).unwrap();
        let run = |args: &[&str]| {
            let args: Vec<String> = args.iter().map(|a| a.to_string()).collect();
            run_check(&crate::cli::parse(&crate::cli::UPDATE_CHECK, &args).unwrap())
        };
        let (ok, broken) = (ok.display().to_string(), broken.display().to_string());
        assert!(run(&["--feed", ok.as_str(), "--unsigned"]).is_ok());
        assert!(run(&["--feed", ok.as_str(), "--unsigned", "--json"]).is_ok());
        let data = d.join("node");
        assert!(run(&["--feed", ok.as_str(), "--unsigned", "--data-dir", data.to_str().unwrap()]).is_ok());
        assert!(!data.exists(), "checking the rules must leave the node alone");
        assert!(run(&["--feed", broken.as_str(), "--unsigned"]).is_err());
        assert!(run(&["--feed", broken.as_str(), "--unsigned", "--json"]).is_err());
        assert!(run(&["--feed", ok.as_str()]).is_err(), "without --unsigned it wants good.json.sig");
        assert!(run(&["--unsigned"]).is_err());
        assert!(run(&["--feed", ok.as_str(), "--unsigned", "--require-pq"]).is_err());
        // The same list with only an ECDSA signature still fails the signed check.
        let (json, sig) = sign_bytes(good, &SECRET);
        std::fs::write(d.join("good.json.sig"), &sig).unwrap();
        let args = crate::cli::parse(&crate::cli::UPDATE_CHECK, &["--feed".into(), ok.clone()]).unwrap();
        assert_eq!(Held::verify(&json, &sig, trust()).unwrap_err(), releases::Error::NoCoSignature);
        let error = check_file_with(&args, std::path::Path::new(&ok), trust()).unwrap_err();
        assert!(error.msg.contains("no post-quantum co-signature"), "{error:?}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A fetcher that serves whatever the test put up, and records URLs.
    #[derive(Clone, Default)]
    struct Served(Arc<Mutex<Hosted>>);

    /// The two files up (or none: unreachable), and the URLs asked for.
    type Hosted = (Option<(Vec<u8>, Vec<u8>)>, Vec<String>);

    impl Served {
        fn put(&self, pair: (Vec<u8>, Vec<u8>)) {
            self.0.lock().unwrap().0 = Some(pair);
        }
        fn down(&self) {
            self.0.lock().unwrap().0 = None;
        }
    }

    impl Fetcher for Served {
        fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
            let mut g = self.0.lock().unwrap();
            g.1.push(r.url.clone());
            assert_eq!(r.user_agent, GENERIC_USER_AGENT, "nothing names the validator");
            let pair = g.0.clone().ok_or_else(|| FetchError::Transport("connection refused".into()))?;
            Ok(if r.url.ends_with(".sig") { pair.1 } else { pair.0 })
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-update-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn checker(served: &Served, d: &std::path::Path, software_id: Option<[u8; 32]>) -> UpdateChecker {
        checker_at(served, d, software_id, 1_793_620_800)
    }

    /// The node reads the updater's files afresh at its next view. A test
    /// that rewrites status.json at once, at the same length, can land in
    /// the same file-time tick, and updater_files' stamp (time, length)
    /// would then give the status it read before.
    fn reread(c: &UpdateChecker) {
        *c.updater_seen.lock().unwrap_or_else(|p| p.into_inner()) = None;
    }

    /// [`checker`] with its clock at `now` (protocol time).
    fn checker_at(served: &Served, d: &std::path::Path, software_id: Option<[u8; 32]>, now: u64) -> UpdateChecker {
        checker_with_clock(served, d, software_id, Arc::new(ManualClock::at(now)))
    }

    fn checker_with_clock(
        served: &Served,
        d: &std::path::Path,
        software_id: Option<[u8; 32]>,
        clock: Arc<ManualClock>,
    ) -> UpdateChecker {
        UpdateChecker::new(Params {
            fetcher: Box::new(served.clone()),
            url: "https://6529.io/validator/releases.json".into(),
            dir: d.to_path_buf(),
            trust: trust(),
            software_id,
            version: "0.1.0".into(),
            clock,
            mainnet: true,
            check: true,
            auto: false,
        })
    }

    #[test]
    fn a_disagreement_warns_without_changing_the_list_or_check_schedule() {
        let d = dir("disagree");
        let s = Served::default();
        let clock = Arc::new(ManualClock::at(1_793_620_800));
        let c = checker_with_clock(&s, &d, Some([5; 32]), clock.clone());
        let first = signed(&feed(42, vec![release("0.1.0-rc.5", "test", 5)]), &SECRET);
        let other = signed(&feed(42, vec![release("0.1.0-rc.6", "test", 6)]), &SECRET);
        s.put(first.clone());
        let before = c.check();
        let old_view = serde_json::to_value(&before).unwrap();
        assert!(old_view.get("warning").is_none());
        assert_eq!(serde_json::from_value::<UpdateView>(old_view).unwrap(), before);
        let envelope = releases::envelope::encode(&first.0, &first.1);
        c.lock().publish_due = None;
        // A list without both valid signatures is a failed check instead.
        s.put((other.0.clone(), first.1.clone()));
        let bad = c.check();
        assert!(bad.error.is_some() && bad.warning.is_none());
        clock.advance(30);
        s.put(other.clone());
        let v = c.check();
        assert_eq!(v.error, None);
        assert_eq!((v.state.word(), v.sequence), ("CURRENT", Some(42)));
        assert_eq!((v.received_unix, &v.latest), (before.received_unix, &before.latest));
        assert_eq!(v.checked_unix, Some(1_793_620_830));
        assert_eq!(c.lock().failures, 0);
        assert!(c.lock().publish_due.is_none());
        assert_eq!(c.lock().held.as_ref().unwrap().envelope(), envelope);
        assert_eq!(std::fs::read(d.join(HELD_FILE)).unwrap(), envelope);
        let json = serde_json::to_value(&v).unwrap();
        let warning = json["warning"].as_str().unwrap();
        assert!(warning.contains("sequence 42"));
        for bytes in [&first.0, &other.0] {
            assert!(warning.contains(&releases::hex(&releases::digest(bytes))));
        }
        assert_eq!(c.check().warning, v.warning);
        s.put(signed(&feed(43, vec![]), &SECRET));
        let newer = c.check();
        assert_eq!((newer.sequence, newer.warning), (Some(43), None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_new_signature_or_spacing_is_not_a_disagreement() {
        let d = dir("reissued");
        let s = Served::default();
        let mut c = checker(&s, &d, None);
        let other = [0x43; 32];
        static KEYS: std::sync::OnceLock<[[u8; 65]; 2]> = std::sync::OnceLock::new();
        c.p.trust = releases::testing::historical_trust(
            KEYS.get_or_init(|| [key(), keys::eip712::public_key_of_secret(&other).unwrap()]),
        );
        let body = feed(8, vec![]).canonical();
        let first = releases::testing::co_signed(&body);
        let (_, array) = releases::pq::split(&first).unwrap().unwrap();
        let entry = std::str::from_utf8(&array[1..array.len() - 1]).unwrap();
        let more = releases::testing::with_member(&body, &format!("{entry},{entry}"));
        let spaced = releases::testing::co_signed(&[b"  ", &body[..]].concat());
        for pair in [
            sign_bytes(first.clone(), &SECRET),
            sign_bytes(first, &other),
            sign_bytes(more, &SECRET),
            sign_bytes(spaced, &SECRET),
        ] {
            s.put(pair);
            let v = c.check();
            assert_eq!((v.sequence, v.error, v.warning), (Some(8), None, None));
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_signed_extension_change_from_peers_warns_once_and_stays_ignored() {
        // Another test can reach the same warning first. Tracing caches
        // interest in that line across threads, even though the writer
        // below belongs to this thread. Run this check in its own process.
        const CHILD: &str = "VALIDATOR_PEER_WARNING_TEST_CHILD";
        const NAME: &str = "update::tests::a_signed_extension_change_from_peers_warns_once_and_stays_ignored";
        if std::env::var_os(CHILD).is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--test-threads=1"])
                .env(CHILD, "1")
                .output()
                .unwrap();
            // A filter that matches no tests also exits successfully.
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(output.status.success() && stdout.contains("1 passed"), "{output:?}");
            return;
        }
        struct Capture(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Capture {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let d = dir("peer-disagreement");
        let s = Served::default();
        let c = checker(&s, &d, None);
        let f = feed(8, vec![]);
        s.put(signed(&f, &SECRET));
        let before = c.check();
        let body = with_field(&f.canonical(), r#""extension":{"pq_signatures":"kept as data"}"#);
        let (json, sig) = sign_bytes(releases::testing::co_signed(&body), &SECRET);
        assert_eq!(Held::verify(&json, &sig, trust()).unwrap().feed, f);
        let envelope = releases::envelope::encode(&json, &sig);
        let log = Arc::new(Mutex::new(Vec::new()));
        let writer = log.clone();
        let sub = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || Capture(writer.clone()))
            .finish();
        tracing::subscriber::with_default(sub, || {
            for name in ["one", "two", "three"] {
                assert_eq!(c.offer(&envelope, &PeerRef(name.into())), Verdict::Ignore);
            }
        });
        let after = c.view();
        assert_eq!(after.checked_unix, before.checked_unix);
        let warning = after.warning.unwrap();
        assert_eq!(String::from_utf8_lossy(&log.lock().unwrap()).matches(&warning).count(), 1);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_newer_release_is_found_and_the_list_kept() {
        let d = dir("newer");
        let s = Served::default();
        s.put(signed(&feed(2, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]), &SECRET));
        let c = checker(&s, &d, Some([5; 32]));
        assert_eq!(c.view().state, UpdateVerdict::Unknown);
        let v = c.check();
        assert_eq!(
            (v.state.word(), v.current.as_str(), v.latest.as_deref()),
            ("AVAILABLE", "0.1.0-rc.5", Some("0.1.0-rc.6"))
        );
        assert!(v.newer && v.listed && v.error.is_none());
        assert_eq!(v.severity.as_deref(), Some("normal"));
        assert_eq!(v.files[0].sha256, releases::hex(&[6; 32]));
        assert_eq!(v.source.as_deref(), Some(FROM_6529));
        assert_eq!(v.checked_unix, Some(1_793_620_800));
        assert_eq!(
            s.0.lock().unwrap().1,
            ["https://6529.io/validator/releases.json", "https://6529.io/validator/releases.json.sig"]
        );
        // Kept on disk: a new checker over the folder holds it at once.
        let again = checker(&Served::default(), &d, Some([5; 32]));
        assert_eq!(again.view().latest.as_deref(), Some("0.1.0-rc.6"));
        assert_eq!(again.view().sequence, Some(2));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The rule starts the chain reads come from the verified list held,
    /// for its own chain alone, with the list's sequence, and survive a
    /// restart (the list kept on disk). No list held, or one with no word
    /// on the chain, gives none. A list signed by another key is never
    /// held, so its starts never reach the chain. Must fail: a release
    /// check that reads the starts of any chain, or of a list it didn't
    /// verify.
    #[test]
    fn the_chain_reads_rule_starts_from_the_verified_list_held() {
        let d = dir("rule-starts");
        let s = Served::default();
        let chain = [0xc1; 32];
        let other = [0xc2; 32];
        let start = |c: &[u8; 32], v: u32, day: &str| releases::RuleStart {
            chain: format!("0x{}", releases::hex(c)),
            rule_version: v,
            day: day.into(),
        };
        let c = checker(&s, &d, Some([5; 32]));
        assert_eq!(c.rule_starts(&chain), None, "no list held");
        let mut f = feed(7, vec![release("0.1.0-rc.5", "test", 5)]);
        f.rule_starts =
            vec![start(&chain, 6, "2026-11-30"), start(&other, 2, "2026-12-03"), start(&chain, 7, "2026-12-01")];
        // Signed by a key this release doesn't trust: refused, nothing held.
        s.put(signed(&f, &[0x43; 32]));
        assert!(c.check().error.is_some());
        assert_eq!(c.rule_starts(&chain), None, "an unverified list gives nothing");
        s.put(signed(&f, &SECRET));
        c.check();
        let want =
            node_api::ports::ListedRuleStarts { sequence: 7, starts: vec![(6, 20_787), (7, 20_788)], newer: false };
        assert_eq!(c.rule_starts(&chain), Some(want.clone()));
        assert_eq!(c.rule_starts(&other).map(|l| l.starts), Some(vec![(2, 20_790)]));
        assert_eq!(c.rule_starts(&[0xc3; 32]), None, "no word on another chain");
        // Kept on disk: a restart reads the same.
        let again = checker(&Served::default(), &d, Some([5; 32]));
        assert_eq!(again.rule_starts(&chain), Some(want));
        // A newer list naming a newer release says so.
        let mut g = feed(8, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]);
        g.rule_starts = f.rule_starts.clone();
        s.put(signed(&g, &SECRET));
        c.check();
        assert_eq!(c.rule_starts(&chain).map(|l| (l.sequence, l.newer)), Some((8, true)));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A list whose rule_starts break a rule is held whole, its newer
    /// release and unsafe version counted, and gives the chain no starts:
    /// a broken field never costs a node the rest of the list. The mutant
    /// "a broken rule_starts refuses the list" leaves the old list held and
    /// fails here.
    #[test]
    fn a_list_with_broken_rule_starts_is_held_without_them() {
        let d = dir("rule-starts-broken");
        let s = Served::default();
        let chain = [0xc1; 32];
        let c = checker(&s, &d, Some([5; 32]));
        let mut f = feed(9, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]);
        f.releases[0].severity = Some("urgent".into());
        f.unsafe_versions =
            vec![releases::UnsafeVersion { version: "0.1.0-rc.5".into(), reason: "It signs a fork.".into() }];
        f.rule_starts = vec![releases::RuleStart {
            chain: format!("0x{}", releases::hex(&chain)),
            rule_version: 1,
            day: "2026-11-30".into(),
        }];
        s.put(signed(&f, &SECRET));
        let v = c.check();
        assert_eq!((v.sequence, v.newer, v.state.word()), (Some(9), true, "URGENT"), "held whole: {v:?}");
        assert!(v.unsafe_reason.is_some(), "the unsafe version counts");
        assert_eq!(c.rule_starts(&chain), None, "no starts from a broken field");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_saved_list_keeps_its_floor_while_the_clock_catches_up() {
        let d = dir("future");
        std::fs::create_dir_all(&d).unwrap();
        let s = Served::default();
        let now = 1_793_620_800;
        let clock = Arc::new(ManualClock::at(now));
        let mut f = feed(9, vec![release("0.1.0-rc.5", "test", 5)]);
        f.published = releases::time::format_utc(now + 301);
        let (j, sig) = signed(&f, &SECRET);
        let envelope = releases::envelope::encode(&j, &sig);
        s.put((j, sig));
        let c = checker(&s, &d, Some([5; 32]));
        assert_eq!(c.check().sequence, None);
        assert_eq!(c.offer(&envelope, &PeerRef("future".into())), Verdict::Ignore);
        assert_eq!(c.view().sequence, None);

        std::fs::write(d.join(HELD_FILE), &envelope).unwrap();
        let c = checker_with_clock(&s, &d, Some([5; 32]), clock.clone());
        assert_eq!(c.view().sequence, Some(9));
        assert_eq!(c.view().state, UpdateVerdict::Unknown);
        assert!(c.view().error.unwrap().contains("clock"));
        assert!(c.lock().held.is_none());
        f.sequence = 8;
        f.published = releases::time::format_utc(now);
        let (j, sig) = signed(&f, &SECRET);
        let older = releases::envelope::encode(&j, &sig);
        s.put((j, sig));
        assert_eq!(c.offer(&older, &PeerRef("older".into())), Verdict::Reject);
        assert_eq!(c.check().sequence, Some(9));
        assert!(c.lock().publish_due.is_none());
        assert_eq!(std::fs::read(d.join(HELD_FILE)).unwrap(), envelope);
        clock.advance(1);
        assert_eq!(c.lock().held.as_ref().unwrap().feed.sequence, 9);
        assert!(c.view().listed);

        let c = checker(&s, &d, Some([5; 32]));
        f.sequence = 10;
        s.put(signed(&f, &SECRET));
        assert_eq!(c.check().sequence, Some(10));
        assert!(c.lock().ahead.is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn this_release_has_reached_the_first_release_requiring_both_signatures() {
        let built = releases::Version::parse(node_api::RELEASE).unwrap();
        let first = releases::Version::parse(releases::assess::FIRST_ENFORCING_RELEASE).unwrap();
        assert!(built >= first, "This build predates the first release that requires both signatures.");
    }

    #[test]
    fn an_older_list_is_refused_from_the_host_and_from_peers() {
        let d = dir("rollback");
        let s = Served::default();
        let new = signed(&feed(5, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]), &SECRET);
        let old = signed(&feed(4, vec![release("0.1.0-rc.5", "test", 5)]), &SECRET);
        s.put(new.clone());
        let c = checker(&s, &d, Some([5; 32]));
        assert!(c.check().newer);
        // The host serves an older list (a stale copy hiding rc.6).
        s.put(old.clone());
        let v = c.check();
        assert_eq!(v.sequence, Some(5), "the held list stays");
        assert!(v.newer, "rc.6 is still known");
        let e = v.error.unwrap();
        assert!(e.contains("older than the one this validator holds"), "{e}");
        // A peer sends the older one: refused, counted against it.
        let peer = PeerRef("12D3KooWpeer".into());
        assert_eq!(c.offer(&releases::envelope::encode(&old.0, &old.1), &peer), Verdict::Reject);
        // The same list again: ignored, no penalty.
        assert_eq!(c.offer(&releases::envelope::encode(&new.0, &new.1), &peer), Verdict::Ignore);
        // After a restart the floor holds.
        let c2 = checker(&s, &d, Some([5; 32]));
        assert_eq!(c2.offer(&releases::envelope::encode(&old.0, &old.1), &PeerRef("p2".into())), Verdict::Reject);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A peer behind gets the held list passed on, unless only a home's
    /// onion host had the old one: the session host's publish would tell a
    /// peer connected to both hosts that they belong together.
    #[test]
    fn an_older_list_through_the_onion_host_alone_is_not_answered() {
        let d = dir("onion-old");
        let s = Served::default();
        let new = signed(&feed(5, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]), &SECRET);
        let old = signed(&feed(4, vec![release("0.1.0-rc.5", "test", 5)]), &SECRET);
        s.put(new);
        let c = checker(&s, &d, Some([5; 32]));
        assert_eq!(c.check().sequence, Some(5));
        // The check's own publish of the new list, as if done long ago.
        c.lock().publish_due = None;
        let via_onion = PeerRef(format!("{}12D3KooWpeer", node_api::ports::ONION_HOST_FROM));
        assert_eq!(c.offer(&releases::envelope::encode(&old.0, &old.1), &via_onion), Verdict::Reject);
        assert!(c.lock().publish_due.is_none(), "no publish for the onion host's peer");
        // The same from a peer of the session host: passed on.
        assert_eq!(
            c.offer(&releases::envelope::encode(&old.0, &old.1), &PeerRef("12D3KooWother".into())),
            Verdict::Reject
        );
        assert!(c.lock().publish_due.is_some(), "passed on to a peer behind");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_bad_signature_or_an_unreachable_host_is_a_quiet_failure() {
        let d = dir("quiet");
        let s = Served::default();
        let c = checker(&s, &d, Some([5; 32]));
        // Unreachable.
        let v = c.check();
        assert_eq!(v.state, UpdateVerdict::Unknown);
        assert!(v.error.as_deref().unwrap().starts_with("the release list could not be reached"), "{v:?}");
        // Signed by another key, naming itself.
        s.put(signed(&feed(1, vec![release("0.1.0-rc.5", "test", 5)]), &[0x11; 32]));
        let v = c.check();
        assert_eq!(v.error.as_deref(), Some("the release list is signed by a key this release does not know"));
        // Tampered after signing.
        let (json, sig) = signed(&feed(1, vec![release("0.1.0-rc.5", "test", 5)]), &SECRET);
        let tampered = String::from_utf8(json).unwrap().replace("Faster", "Slower").into_bytes();
        s.put((tampered, sig));
        let v = c.check();
        assert_eq!(v.error.as_deref(), Some("the release list's signature is not 6529's"));
        assert_eq!(v.sequence, None, "nothing was taken");
        // Then a good one: the error clears.
        s.put(signed(&feed(1, vec![release("0.1.0-rc.5", "test", 5)]), &SECRET));
        let v = c.check();
        assert_eq!((v.state.word(), v.error.clone()), ("CURRENT", None));
        // Unreachable later: the held list stays, the note says so.
        s.down();
        let v = c.check();
        assert_eq!(v.state, UpdateVerdict::Current);
        assert!(v.error.is_some());
        assert!(words(&v, None, 0, false).contains("Couldn't check for updates: the release list could not be reached"));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The member of a list whose co-signature doesn't hold, each kind of
    /// refusal with the words the holder sees: none; one by the trusted test
    /// key that doesn't verify (a signature of the right size that isn't
    /// its, or one that isn't base64); one by 6529's key, which these tests
    /// don't trust; a member that can't be read.
    fn refused_members() -> [(Option<String>, &'static str); 5] {
        let entry = |key: &str, signature: &str| {
            format!("{{\"algorithm\":\"ml-dsa-87\",\"key\":\"{key}\",\"signature\":\"{signature}\"}}")
        };
        let (test, ours) = (releases::TEST_FEED_PQ_KEY_ID, releases::pq::RELEASES_PQ_KEY_ID);
        let wrong = format!("{}AA==", "A".repeat(6168));
        [
            (None, "6529's release list carries no post-quantum co-signature, which this release requires"),
            (Some(entry(test, &wrong)), "6529's release list has a post-quantum co-signature that doesn't verify"),
            (
                Some(entry(test, "not base64!")),
                "6529's release list has a post-quantum co-signature that doesn't verify",
            ),
            (
                Some(entry(ours, &wrong)),
                "6529's release list has a post-quantum co-signature by a key this release doesn't know",
            ),
            (
                Some("{\"algorithm\":\"ml-dsa-87\"}".to_string()),
                "6529's release list has a post-quantum co-signature that can't be read (",
            ),
        ]
    }

    /// `f` signed with the tests' key, and its member `member` (none: no
    /// member at all).
    fn with_member(f: &Feed, member: Option<&str>) -> (Vec<u8>, Vec<u8>) {
        match member {
            Some(e) => sign_bytes(releases::testing::with_member(&f.canonical(), e), &SECRET),
            None => sign_bytes(f.canonical(), &SECRET),
        }
    }

    /// A list signed with a trusted ECDSA key but without a post-quantum
    /// co-signature that verifies is refused wherever it comes from. From
    /// 6529.io: the check's quiet error, in plain words, and nothing held or
    /// kept. From a peer: ignored, never counted against it (releases
    /// before this one take and pass on such lists), and nothing held. A
    /// list with a co-signature that verifies is then taken as ever. Must
    /// fail: a list taken on its ECDSA signature alone, or a peer punished
    /// for a list its own release takes.
    #[test]
    fn a_list_without_a_co_signature_that_verifies_is_refused() {
        for (n, (member, said)) in refused_members().into_iter().enumerate() {
            let d = dir(&format!("pq-{n}"));
            let rels = vec![release("0.1.1", "stable", 7), release("0.1.0-rc.5", "test", 5)];
            let s = Served::default();
            let pair = with_member(&feed(4, rels.clone()), member.as_deref());
            assert!(Held::verify(&pair.0, &pair.1, trust()).unwrap_err().is_co_signature(), "{n}");
            s.put(pair);
            let c = checker(&s, &d, Some([5; 32]));
            let v = c.check();
            assert_eq!((v.sequence, v.latest.as_deref(), v.state.word()), (None, None, "UNKNOWN"), "{n}");
            assert!(v.error.as_deref().unwrap().starts_with(said), "{n}: {v:?}");
            assert!(!d.join(HELD_FILE).exists(), "{n}: nothing kept");
            let newer = with_member(&feed(5, rels.clone()), member.as_deref());
            let peer = PeerRef("12D3KooWpeer".into());
            assert_eq!(c.offer(&releases::envelope::encode(&newer.0, &newer.1), &peer), Verdict::Ignore, "{n}");
            assert_eq!(c.view().sequence, None, "{n}: nothing held from the peer");
            assert!(c.lock().publish_due.is_none(), "{n}: nothing to pass on");
            // The same list co-signed: taken from the peer.
            let good = signed(&feed(5, rels), &SECRET);
            assert_eq!(c.offer(&releases::envelope::encode(&good.0, &good.1), &peer), Verdict::Accept, "{n}");
            assert_eq!(c.view().sequence, Some(5));
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A list without a co-signature that verifies counts for nothing in
    /// gossip: a bad ECDSA signature on it is still a bad signature, counted
    /// against the sender; one older than the list held is ignored, and the
    /// held list is passed on so the sender catches up. Must fail: a forged
    /// list let off as "only its co-signature", or a sender behind left
    /// behind.
    #[test]
    fn gossip_judges_the_signature_before_the_co_signature() {
        let d = dir("pq-gossip");
        let rels = vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)];
        let c = checker(&Served::default(), &d, Some([5; 32]));
        let peer = PeerRef("12D3KooWpeer".into());
        let bare = with_member(&feed(6, rels.clone()), None);
        let mut bad = bare.1.clone();
        let at = bad.len() - 4;
        bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(c.offer(&releases::envelope::encode(&bare.0, &bad), &peer), Verdict::Reject);
        let held = signed(&feed(5, rels.clone()), &SECRET);
        assert_eq!(c.offer(&releases::envelope::encode(&held.0, &held.1), &peer), Verdict::Accept);
        c.lock().publish_due = None;
        let older = with_member(&feed(4, rels), None);
        assert_eq!(c.offer(&releases::envelope::encode(&older.0, &older.1), &peer), Verdict::Ignore);
        assert!(c.lock().publish_due.is_some(), "the held list is passed on to a peer behind");
        assert_eq!(c.view().sequence, Some(5));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A list a release before this one kept, without the co-signature, is
    /// not held at start, as a list that doesn't verify: the view says so
    /// calmly, nothing is assessed from it, and the first co-signed list
    /// replaces it. Must fail: a node that keeps acting on a list it would
    /// refuse from 6529.io.
    #[test]
    fn a_held_list_without_a_co_signature_is_not_held_at_start() {
        for (n, (member, said)) in refused_members().into_iter().enumerate() {
            let d = dir(&format!("pq-start-{n}"));
            std::fs::create_dir_all(&d).unwrap();
            let rels = vec![release("0.1.1", "stable", 7), release("0.1.0-rc.5", "test", 5)];
            let (json, sig) = with_member(&feed(4, rels.clone()), member.as_deref());
            std::fs::write(d.join(HELD_FILE), releases::envelope::encode(&json, &sig)).unwrap();
            let s = Served::default();
            let c = checker(&s, &d, Some([5; 32]));
            let v = c.view();
            assert_eq!((v.sequence, v.latest.as_deref(), v.state.word()), (None, None, "UNKNOWN"), "{n}");
            let e = v.error.unwrap();
            assert!(e.starts_with("the release list kept in ") && e.contains(said), "{n}: {e}");
            assert!(e.contains("holds none until a list with a co-signature that verifies comes"), "{e}");
            assert!(c.backup_duty() && c.rule_starts(&[0xc1; 32]).is_none(), "{n}: nothing read from it");
            s.put(signed(&feed(5, rels), &SECRET));
            let v = c.check();
            assert_eq!((v.sequence, v.error), (Some(5), None), "{n}");
            assert_eq!(checker(&Served::default(), &d, Some([5; 32])).view().sequence, Some(5), "{n}: kept");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// `update check --feed`'s exit: 0 only for a list whose signature and
    /// co-signature verify; 1 for a list without a co-signature, or with
    /// one that doesn't verify, is by a key this release doesn't know or
    /// can't be read, with `--require-pq` or without (scripts still pass
    /// it). Must fail: a release procedure that lets a list out without a
    /// co-signature that verifies.
    #[test]
    fn update_check_feed_passes_only_a_list_whose_co_signature_verifies() {
        let d = dir("pq-feed-file");
        std::fs::create_dir_all(&d).unwrap();
        let file = d.join("releases.json");
        let args = |more: &[&str]| {
            let mut a = vec!["--feed".to_string(), file.display().to_string()];
            a.extend(more.iter().map(|s| s.to_string()));
            crate::cli::parse(&crate::cli::UPDATE_CHECK, &a).unwrap()
        };
        let put = |pair: (Vec<u8>, Vec<u8>)| {
            std::fs::write(&file, pair.0).unwrap();
            std::fs::write(d.join("releases.json.sig"), pair.1).unwrap();
        };
        let mut f = feed(4, vec![release("0.1.0-rc.5", "test", 5)]);
        f.published = releases::time::format_utc(wall_now());
        put(signed(&f, &SECRET));
        let forms: [&[&str]; 4] = [&[], &["--require-pq"], &["--json"], &["--require-pq", "--json"]];
        for more in forms {
            assert!(check_file_with(&args(more), &file, trust()).is_ok(), "{more:?}");
        }
        for (published, why) in [("2000-01-01T00:00:00Z", "30 days"), ("2099-01-01T00:00:00Z", "five minutes ahead")] {
            let mut expired = f.clone();
            expired.published = published.into();
            put(signed(&expired, &SECRET));
            for more in forms {
                let e = check_file_with(&args(more), &file, trust()).unwrap_err();
                assert!(e.msg.contains(why), "{more:?}: {e:?}");
            }
        }
        for (n, (member, said)) in refused_members().into_iter().enumerate() {
            put(with_member(&f, member.as_deref()));
            for more in forms {
                let e = check_file_with(&args(more), &file, trust()).unwrap_err();
                assert_eq!(e.code, crate::cli::exit::FAILED, "{n} {more:?}");
                assert!(e.msg.contains(said), "{n}: {}", e.msg);
            }
        }
        let mut broken = f.clone();
        broken.rule_starts = vec![releases::RuleStart {
            chain: format!("0x{}", releases::hex(&[0xc1; 32])),
            rule_version: 1,
            day: "2026-11-30".into(),
        }];
        put(signed(&broken, &SECRET));
        for more in forms {
            let e = check_file_with(&args(more), &file, trust()).unwrap_err();
            assert!(e.msg.contains("without its rule starts"), "{more:?}: {e:?}");
        }
        // A validator reads broken content as absent. The release check
        // must still catch it before printing either output format.
        let mut list = serde_json::to_value(&f).unwrap();
        for (content, valid) in [(serde_json::json!({}), true), (serde_json::json!(7), false)] {
            list["content"] = content;
            let json = releases::testing::co_signed(&serde_json::to_vec(&list).unwrap());
            put(sign_bytes(json, &SECRET));
            for more in forms {
                let result = check_file_with(&args(more), &file, trust());
                if valid {
                    assert!(result.is_ok(), "{more:?}");
                } else {
                    let e = result.unwrap_err();
                    assert_eq!(e.code, crate::cli::exit::FAILED);
                    assert!(e.msg.contains("without its picture map and block list"), "{more:?}: {e:?}");
                }
            }
        }
        // The release's own keys don't know the tests' ECDSA key at all.
        put(signed(&f, &SECRET));
        assert_eq!(check_file(&args(&[]), &file).unwrap_err().code, crate::cli::exit::FAILED);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn peers_pass_newer_lists_on_and_garbage_counts_against_them() {
        let d = dir("gossip");
        let c = checker(&Served::default(), &d, Some([5; 32]));
        let peer = PeerRef("12D3KooWpeer".into());
        let (json, sig) =
            signed(&feed(3, vec![release("0.1.1", "stable", 7), release("0.1.0-rc.5", "test", 5)]), &SECRET);
        assert_eq!(c.offer(b"garbage", &peer), Verdict::Reject);
        let mut bad = sig.clone();
        let at = bad.len() - 4;
        bad[at] = if bad[at] == b'0' { b'1' } else { b'0' };
        assert_eq!(c.offer(&releases::envelope::encode(&json, &bad), &peer), Verdict::Reject);
        // A key a later release may trust: ignored, not the sender's fault.
        let other = signed(&feed(9, vec![release("0.1.0-rc.5", "test", 5)]), &[0x11; 32]);
        assert_eq!(c.offer(&releases::envelope::encode(&other.0, &other.1), &peer), Verdict::Ignore);
        let env = releases::envelope::encode(&json, &sig);
        assert_eq!(c.offer(&env, &peer), Verdict::Accept);
        let v = c.view();
        assert_eq!(
            (v.latest.as_deref(), v.source.as_deref(), v.state.word()),
            (Some("0.1.1"), Some(FROM_PEERS), "AVAILABLE")
        );
        // The rate: past six an hour, the rest is ignored unread.
        let spam = PeerRef("12D3KooWspam".into());
        for _ in 0..OFFERS_PER_PEER_PER_HOUR {
            assert_eq!(c.offer(b"garbage", &spam), Verdict::Reject);
        }
        assert_eq!(c.offer(b"garbage", &spam), Verdict::Ignore);
        assert_eq!(c.offer(&env, &PeerRef("other".into())), Verdict::Ignore, "held already");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn urgency_unsafe_versions_and_deadlines_reach_the_view() {
        let d = dir("urgent");
        let s = Served::default();
        let mut f = feed(1, vec![release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)]);
        f.releases[0].severity = Some("urgent".into());
        f.releases[0].reason = Some("it fixes a crash when Tor restarts".into());
        f.unsafe_versions
            .push(releases::UnsafeVersion { version: "0.1.0-rc.5".into(), reason: "it can sign twice.".into() });
        f.min_supported = Some("0.1.1".into());
        f.deadline = Some("2026-12-01T00:00:00Z".into());
        f.deadline_reason = Some("0.1.0 can't read Ethereum after its December upgrade.".into());
        s.put(signed(&f, &SECRET));
        let c = checker(&s, &d, Some([5; 32]));
        let v = c.check();
        assert_eq!(v.state, UpdateVerdict::Urgent);
        assert_eq!(v.severity.as_deref(), Some("urgent"));
        assert_eq!(v.reason.as_deref(), Some("it fixes a crash when Tor restarts"));
        assert_eq!(v.unsafe_reason.as_deref(), Some("it can sign twice."));
        assert_eq!(v.deadline_unix, Some(1_796_083_200));
        // The list's oldest supported release, for the Network page's marks.
        assert_eq!(v.min_supported.as_deref(), Some("0.1.1"));
        let w = words(&v, None, 1_793_620_800, false);
        assert!(w.contains("Urgent: 0.1.0-rc.5 is listed as unsafe. It can sign twice.\n"), "{w}");
        assert!(w.contains("Urgent: 0.1.0-rc.6 is an urgent update (it fixes a crash when Tor restarts).\n"), "{w}");
        assert!(!w.contains("UNSAFE") && !w.contains("URGENT:"), "sentence case: {w}");
        assert!(w.contains("Install a newer release before Tue 1 Dec 2026."), "{w}");
        assert!(w.contains(&releases::hex(&[6; 32])), "the SHA-256s: {w}");
        // A test network has no deadline.
        let t = UpdateChecker::new(Params { mainnet: false, ..params(&s, &dir("urgent-dev")) });
        assert_eq!(t.check().deadline_unix, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Before any list, the view's channel is the build's own by its version
    /// (releases::channel_of): test below 1.0, the plain numbers too.
    #[test]
    fn the_channel_before_a_list_is_the_versions_own() {
        let s = Served::default();
        for (version, channel) in [("0.1.0-rc.26", "test"), ("0.27.0", "test"), ("1.0.0", "stable")] {
            let d = dir(&format!("channel-{version}"));
            let c = UpdateChecker::new(Params { version: version.into(), ..params(&s, &d) });
            assert_eq!(c.view().channel, channel, "{version}");
        }
    }

    fn params(s: &Served, d: &std::path::Path) -> Params {
        Params {
            fetcher: Box::new(s.clone()),
            url: "https://6529.io/validator/releases.json".into(),
            dir: d.to_path_buf(),
            trust: trust(),
            software_id: Some([5; 32]),
            version: "0.1.0".into(),
            clock: Arc::new(ManualClock::at(1_793_620_800)),
            mainnet: true,
            check: true,
            auto: false,
        }
    }

    /// A saver that fails at one step of `write_durably`, leaving the files
    /// as a crash or a full disk would at that step.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Cut {
        /// Saves.
        None,
        /// Nothing written: no space, or no permission.
        BeforeWrite,
        /// The temporary file written, the process gone before the rename.
        BeforeRename,
        /// Renamed, then the flush failed: the new file is in place.
        AfterRename,
    }

    fn cut_save(cut: Arc<Mutex<Cut>>) -> Box<Save> {
        Box::new(move |dir: &std::path::Path, name: &str, bytes: &[u8]| {
            let at = *cut.lock().unwrap();
            match at {
                Cut::None => node::store::write_durably(dir, name, bytes),
                Cut::BeforeWrite => Err(std::io::Error::other("no space left on the disk")),
                Cut::BeforeRename => {
                    std::fs::create_dir_all(dir)?;
                    std::fs::write(dir.join(format!(".{name}.1.0.ab.tmp")), bytes)?;
                    Err(std::io::Error::other("the process stopped"))
                }
                Cut::AfterRename => {
                    node::store::write_durably(dir, name, bytes)?;
                    Err(std::io::Error::other("the flush after the rename failed"))
                }
            }
        })
    }

    fn urgent_feed(sequence: u64) -> Feed {
        let mut f = feed(
            sequence,
            vec![release("0.1.0-rc.7", "test", 7), release("0.1.0-rc.6", "test", 6), release("0.1.0-rc.5", "test", 5)],
        );
        f.releases[0].severity = Some("urgent".into());
        f.releases[0].reason = Some("it fixes the release list".into());
        f
    }

    /// REL-02 (B108): at every step of a save that stops, a restart holds
    /// the list saved before or the new one, whole, and never takes a list
    /// below it. The save's failure is the view's error until a save works.
    #[test]
    fn an_interrupted_save_keeps_the_list_saved_before() {
        let ten = signed(&urgent_feed(10), &SECRET);
        let eleven = signed(&urgent_feed(11), &SECRET);
        let nine = signed(&feed(9, vec![release("0.1.0-rc.6", "test", 6)]), &SECRET);
        let env = |p: &(Vec<u8>, Vec<u8>)| releases::envelope::encode(&p.0, &p.1);
        for (cut, after_restart) in
            [(Cut::BeforeWrite, 10), (Cut::BeforeRename, 10), (Cut::AfterRename, 11), (Cut::None, 11)]
        {
            let d = dir(&format!("cut-{cut:?}"));
            let s = Served::default();
            let how = Arc::new(Mutex::new(Cut::None));
            let c = UpdateChecker::with_save(params(&s, &d), cut_save(how.clone()));
            s.put(ten.clone());
            assert_eq!(c.check().sequence, Some(10));
            *how.lock().unwrap() = cut;
            s.put(eleven.clone());
            let v = c.check();
            assert_eq!(v.sequence, Some(11), "{cut:?}: the newer list is held and shown");
            assert_eq!(v.state, UpdateVerdict::Urgent);
            if cut == Cut::None {
                assert_eq!(v.error, None);
            } else {
                let e = v.error.clone().unwrap();
                assert!(e.starts_with("the newest release list could not be saved in "), "{cut:?}: {e}");
                assert!(e.contains("holds the one saved before"), "{e}");
            }
            // The restart: the list saved before, or the new one, whole.
            let r = UpdateChecker::with_save(params(&s, &d), cut_save(Arc::new(Mutex::new(Cut::None))));
            assert_eq!(r.view().sequence, Some(after_restart), "{cut:?}");
            assert_eq!(r.view().state, UpdateVerdict::Urgent, "{cut:?}: the urgent notice survives");
            // Nothing below the floor, from the host or a peer.
            assert_eq!(r.offer(&env(&nine), &PeerRef("p".into())), Verdict::Reject, "{cut:?}");
            s.put(nine.clone());
            assert_eq!(r.check().sequence, Some(after_restart), "{cut:?}");
            // The save works again: the next check of the same list saves it
            // and the error clears.
            *how.lock().unwrap() = Cut::None;
            s.put(eleven.clone());
            assert_eq!(c.check().error, None, "{cut:?}");
            let again = checker(&s, &d, Some([6; 32]));
            assert_eq!(again.view().sequence, Some(11), "{cut:?}");
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// The list a peer passes on is saved the same way, and a failed save
    /// shows.
    #[test]
    fn a_peers_list_is_saved_in_one_file() {
        let d = dir("peer-save");
        let how = Arc::new(Mutex::new(Cut::BeforeWrite));
        let c = UpdateChecker::with_save(params(&Served::default(), &d), cut_save(how.clone()));
        let (json, sig) = signed(&urgent_feed(4), &SECRET);
        let env = releases::envelope::encode(&json, &sig);
        assert_eq!(c.offer(&env, &PeerRef("p".into())), Verdict::Accept);
        assert!(c.view().error.unwrap().contains("could not be saved"));
        assert!(!d.join(HELD_FILE).exists());
        // The same list again, now that saving works: saved, no error.
        *how.lock().unwrap() = Cut::None;
        assert_eq!(c.offer(&env, &PeerRef("q".into())), Verdict::Ignore);
        assert_eq!(c.view().error, None);
        assert_eq!(std::fs::read(d.join(HELD_FILE)).unwrap(), env, "one file: the envelope, byte for byte");
        let names: Vec<String> =
            std::fs::read_dir(&d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        assert_eq!(names, [HELD_FILE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// rc.6's two files: read once, kept as the one file, removed. A torn
    /// pair rc.6 left holds nothing; a corrupt envelope says so.
    #[test]
    fn rc6s_two_files_move_into_one() {
        let pair = |d: &std::path::Path, p: &(Vec<u8>, Vec<u8>)| {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("releases.json"), &p.0).unwrap();
            std::fs::write(d.join("releases.json.sig"), &p.1).unwrap();
        };
        let ten = signed(&urgent_feed(10), &SECRET);
        let eleven = signed(&urgent_feed(11), &SECRET);
        let nine = signed(&feed(9, vec![release("0.1.0-rc.6", "test", 6)]), &SECRET);
        let env = |p: &(Vec<u8>, Vec<u8>)| releases::envelope::encode(&p.0, &p.1);
        // The two files, migrated.
        let d = dir("migrate");
        pair(&d, &ten);
        let c = checker(&Served::default(), &d, Some([6; 32]));
        assert_eq!((c.view().sequence, c.view().error), (Some(10), None));
        assert_eq!(std::fs::read(d.join(HELD_FILE)).unwrap(), env(&ten));
        assert!(!d.join("releases.json").exists() && !d.join("releases.json.sig").exists());
        assert_eq!(c.offer(&env(&nine), &PeerRef("p".into())), Verdict::Reject);
        // The move's save fails: the two files stay, the list is held, the
        // view says so; the next start tries again.
        let d = dir("migrate-fail");
        pair(&d, &ten);
        let c =
            UpdateChecker::with_save(params(&Served::default(), &d), cut_save(Arc::new(Mutex::new(Cut::BeforeWrite))));
        assert_eq!(c.view().sequence, Some(10));
        assert!(c.view().error.unwrap().contains("could not be saved"));
        assert!(d.join("releases.json").exists() && !d.join(HELD_FILE).exists());
        assert_eq!(checker(&Served::default(), &d, Some([6; 32])).view().sequence, Some(10));
        assert!(d.join(HELD_FILE).exists() && !d.join("releases.json").exists());
        // Stopped after the envelope, before the two were removed: the
        // envelope, and the two go.
        let d = dir("migrate-half");
        pair(&d, &ten);
        std::fs::write(d.join(HELD_FILE), env(&eleven)).unwrap();
        assert_eq!(checker(&Served::default(), &d, Some([6; 32])).view().sequence, Some(11));
        assert!(!d.join("releases.json").exists());
        // rc.6 run again after rc.7 (a rollback) left newer two files: the
        // newer list wins.
        let d = dir("migrate-newer");
        pair(&d, &eleven);
        std::fs::write(d.join(HELD_FILE), env(&ten)).unwrap();
        assert_eq!(checker(&Served::default(), &d, Some([6; 32])).view().sequence, Some(11));
        assert_eq!(std::fs::read(d.join(HELD_FILE)).unwrap(), env(&eleven));
        // rc.6's torn pair (list 10, signature 11): nothing is held.
        let d = dir("migrate-torn");
        pair(&d, &(ten.0.clone(), eleven.1.clone()));
        let c = checker(&Served::default(), &d, Some([6; 32]));
        assert_eq!((c.view().sequence, c.view().state), (None, UpdateVerdict::Unknown));
        assert!(!d.join("releases.json").exists(), "the torn pair is removed");
        // A corrupt envelope: the view says so, and a good list replaces it.
        let d = dir("corrupt");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join(HELD_FILE), b"6529RLS1\0\0").unwrap();
        let s = Served::default();
        let c = checker(&s, &d, Some([6; 32]));
        assert!(c.view().error.unwrap().contains("could not be read"), "{:?}", c.view().error);
        s.put(ten.clone());
        assert_eq!((c.check().sequence, c.view().error), (Some(10), None));
        for name in ["migrate", "migrate-fail", "migrate-half", "migrate-newer", "migrate-torn", "corrupt"] {
            let _ = std::fs::remove_dir_all(dir(name));
        }
    }

    #[test]
    fn the_check_runs_once_an_hour_at_a_random_minute() {
        let h: u64 = 1_793_620_800; // 2026-11-02 12:00 UTC, on the hour
        assert_eq!(next_hour_slot(h + 10, 0), h + 3600);
        assert_eq!(next_hour_slot(h + 3599, 3599), h + 7199);
        assert_eq!(next_hour_slot(h, 7300), h + 3600 + 100);
        for _ in 0..50 {
            let n = next_hour_slot(h + 1800, random_below(3600));
            assert!((h + 3600..h + 7200).contains(&n));
        }
        // Switched off and on: the view says so, and a check comes soon.
        let s = Served::default();
        let c = checker(&s, &dir("switch"), None);
        c.set_check(false);
        assert!(!c.view().check);
        assert_eq!(c.view().next_check_unix, None);
        c.set_check(true);
        let v = c.view();
        assert!(v.check);
        let next = v.next_check_unix.unwrap();
        assert!((1_793_620_800 + 5..=1_793_620_800 + 60).contains(&next), "{next}");
    }

    /// A home validator's fetch of the list goes through Tor, and fails
    /// closed without a Tor client; a rack's goes direct.
    #[test]
    fn a_home_validator_fetches_the_list_through_tor() {
        use node_outbound::{Purpose, Route};
        let home = node_api::Config::parse("").unwrap().validate().unwrap();
        let rack = node_api::Config::parse("mode = \"rack\"").unwrap().validate().unwrap();
        assert!(home.update_check && rack.update_check, "on by default on mainnet");
        assert_eq!(home.update_url, releases::DEFAULT_URL);
        let url = home.update_url.clone();
        let f = node_outbound::OutboundFetcher::new(crate::run::route_policy(&home));
        assert_eq!(f.route(&url), Route::Tor);
        assert_eq!(crate::run::route_policy(&home).route(&url, Purpose::Fetch), Route::Tor);
        let r =
            Request { method: Method::Get, url: url.clone(), user_agent: GENERIC_USER_AGENT.into(), max_bytes: 1024 };
        match f.fetch(&r) {
            Err(FetchError::Transport(m)) => assert!(m.contains("not fetching directly"), "{m}"),
            other => panic!("a home fetch without Tor must fail closed: {other:?}"),
        }
        let r2 = node_outbound::OutboundFetcher::new(crate::run::route_policy(&rack));
        assert_eq!(r2.route(&url), Route::Direct);
        // Home with Tor's fetches off (a warning in the config): direct.
        let mut c = node_api::Config::parse("").unwrap();
        c.tor.fetches = Some(false);
        assert_eq!(crate::run::route_policy(&c.validate().unwrap()).route(&url, Purpose::Fetch), Route::Direct);
        // "Update now" downloads through the same route: a home validator's
        // file comes through Tor too.
        let file = node_api::install::file_url(&url, "0.1.0-rc.11", "6529-Validator-0.1.0.dmg").unwrap();
        assert_eq!(f.route(&file), Route::Tor);
        assert_eq!(r2.route(&file), Route::Direct);
    }

    /// Serves files by URL (a release's, from beside the list).
    #[derive(Clone, Default)]
    struct Files(Arc<Mutex<Vec<FileAt>>>);

    /// A URL and its body.
    type FileAt = (String, Vec<u8>);

    impl Fetcher for Files {
        fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
            let g = self.0.lock().unwrap();
            let body = g.iter().find(|(u, _)| *u == r.url).map(|(_, b)| b.clone()).ok_or(FetchError::Status(404))?;
            if body.len() as u64 > r.max_bytes {
                return Err(FetchError::TooLarge { limit: r.max_bytes });
            }
            Ok(body)
        }
    }

    #[test]
    fn go_back_only_to_a_release_the_list_still_allows() {
        let mut f = feed(
            3,
            vec![
                release("0.1.0-rc.11", "test", 11),
                release("0.1.0-rc.10", "test", 10),
                release("0.1.0-rc.8", "test", 8),
            ],
        );
        let day = node_api::install::CHAIN_FLOORS[0].0;
        // Listed, below the newest, before the switch: yes; itself: no.
        assert!(may_go_back(&f, "0.1.0-rc.10", "0.1.0-rc.11", day - 1, true));
        assert!(!may_go_back(&f, "0.1.0-rc.11", "0.1.0-rc.11", day - 1, true));
        // Not listed.
        assert!(!may_go_back(&f, "0.1.0-rc.9", "0.1.0-rc.11", day - 1, true));
        // rc.8 can't follow chain 2: before the switch yes, from it no (on
        // mainnet; a devnet has no floor).
        assert!(may_go_back(&f, "0.1.0-rc.8", "0.1.0-rc.10", day - 1, true));
        assert!(!may_go_back(&f, "0.1.0-rc.8", "0.1.0-rc.10", day, true));
        assert!(may_go_back(&f, "0.1.0-rc.8", "0.1.0-rc.10", day, false));
        assert!(may_go_back(&f, "0.1.0-rc.10", "0.1.0-rc.11", day, true));
        // Below min_supported, or listed unsafe: no.
        f.min_supported = Some("0.1.0-rc.11".into());
        assert!(!may_go_back(&f, "0.1.0-rc.10", "0.1.0-rc.11", day - 1, true));
        f.min_supported = None;
        f.unsafe_versions
            .push(releases::UnsafeVersion { version: "0.1.0-rc.10".into(), reason: "it signs wrong.".into() });
        assert!(!may_go_back(&f, "0.1.0-rc.10", "0.1.0-rc.11", day - 1, true));
    }

    /// rc.27's numbers on Windows: Windows Installer puts no 0.1.0
    /// candidate over 0.27.0, so the page shows Go back off, with the
    /// reason, and the app refuses with it. A Mac app swaps itself back.
    #[test]
    fn on_windows_go_back_waits_across_a_version_drop() {
        let d = dir("drop");
        let run = d.join("run-update");
        let s = Served::default();
        s.put(signed(&feed(2, vec![release("0.27.0", "test", 27), release("0.1.0-rc.26", "test", 26)]), &SECRET));
        std::fs::create_dir_all(&run).unwrap();
        let file =
            UpdateFile { name: "6529-Validator-Setup-0.1.0-x64.exe".into(), size: 5, sha256: releases::hex(&[26; 32]) };
        let before = node_api::install::Previous {
            format: node_api::install::READY_FORMAT,
            version: "0.1.0-rc.26".into(),
            file,
        };
        std::fs::write(run.join(node_api::install::PREVIOUS_FILE), serde_json::to_vec(&before).unwrap()).unwrap();
        let view = |install: Install| {
            let c = checker(&s, &d, Some([27; 32])).with_downloader(install, run.clone(), Box::new(Files::default()));
            c.check();
            c.view()
        };
        // No updater that holds the way back: the steps by hand.
        let v = view(Install::Windows);
        assert_eq!((v.current.as_str(), v.go_back.as_deref()), ("0.27.0", Some("0.1.0-rc.26")));
        assert!(v.go_back_drop && !v.go_back_by_updater);
        assert_eq!(v.go_back_blocked, Install::Windows.go_back_blocked("0.1.0-rc.26", "0.27.0"));
        assert!(v.go_back_blocked.as_deref().is_some_and(|w| w
            .starts_with("Windows can't install 0.1.0-rc.26 over 0.27.0")
            && w.contains(
                "To go back by hand, turn off Settings › About › Install updates automatically first, or they \
                install 0.27.0 again."
            )
            && w.contains("run 0.1.0-rc.26's Setup.exe from 6529.io/validator")));
        let v = view(Install::MacApp);
        assert_eq!((v.go_back.as_deref(), v.go_back_blocked), (Some("0.1.0-rc.26"), None));
        assert!(!v.go_back_by_updater && !v.go_back_drop);
        // The updater holds both installers (its status's back_ready): Go
        // back is the updater's, which the app asks for; once asked, again
        // only after the updater has run.
        let upd = d.join("updater");
        std::fs::create_dir_all(&upd).unwrap();
        let status = |ready: Option<&str>, ran: u64| {
            let s = node_api::install::UpdaterStatus {
                format: node_api::install::UPDATER_FORMAT,
                updater: "0.27.0".into(),
                ran_unix: ran,
                shown: node_api::sm::auto::Shown::Idle,
                waiting_for: None,
                blocked: None,
                refused: None,
                back_ready: ready.map(str::to_string),
                back_waits: None,
                checking: None,
                skipped: None,
                skipped_for: None,
            };
            std::fs::write(upd.join(node_api::install::UPDATER_STATUS_FILE), serde_json::to_vec(&s).unwrap()).unwrap();
        };
        let mut c =
            checker(&s, &d, Some([27; 32])).with_downloader(Install::Windows, run.clone(), Box::new(Files::default()));
        c.updater_dir = Some(upd.clone());
        c.check();
        status(Some("0.1.0-rc.25"), wall_now());
        reread(&c);
        let v = c.view();
        assert!(!v.go_back_by_updater && v.go_back_blocked.is_some(), "another release ready: {v:?}");
        let refused = c.ask_back("0.1.0-rc.26").unwrap_err();
        assert!(refused.starts_with("Windows can't install 0.1.0-rc.26 over 0.27.0"), "{refused}");
        let c = {
            let mut c = checker(&s, &d, Some([27; 32])).with_downloader(
                Install::Windows,
                run.clone(),
                Box::new(Files::default()),
            );
            c.updater_dir = Some(upd.clone());
            c.check();
            c
        };
        // An updater that held this way back and hasn't run within the
        // hour: Go back waits for it. One that never held it: by hand.
        status(Some("0.1.0-rc.26"), wall_now() - crate::autodl::UPDATER_FRESH);
        reread(&c);
        let v = c.view();
        assert!(!v.go_back_by_updater, "{v:?}");
        assert_eq!(v.go_back_blocked.as_deref(), Some("Go back opens once the automatic updater runs again."));
        status(None, wall_now() - crate::autodl::UPDATER_FRESH);
        reread(&c);
        assert_eq!(c.view().go_back_blocked, Install::Windows.go_back_blocked("0.1.0-rc.26", "0.27.0"));
        status(Some("0.1.0-rc.25"), wall_now() - crate::autodl::UPDATER_FRESH);
        reread(&c);
        assert_eq!(c.view().go_back_blocked, Install::Windows.go_back_blocked("0.1.0-rc.26", "0.27.0"));
        // The updater says when it opens, of this Go back only.
        let waits = "Go back opens when the updater has finished checking 0.27.0, by about 14:05 UTC on 24 November.";
        let held = |to: &str| Some(node_api::install::BackWaits { to: to.into(), line: waits.into() });
        let s2 = node_api::install::UpdaterStatus {
            format: node_api::install::UPDATER_FORMAT,
            updater: "0.27.0".into(),
            ran_unix: wall_now(),
            shown: node_api::sm::auto::Shown::Idle,
            waiting_for: None,
            blocked: None,
            refused: None,
            back_ready: None,
            back_waits: held("0.1.0-rc.25"),
            checking: None,
            skipped: None,
            skipped_for: None,
        };
        std::fs::write(upd.join(node_api::install::UPDATER_STATUS_FILE), serde_json::to_vec(&s2).unwrap()).unwrap();
        reread(&c);
        assert_eq!(c.view().go_back_blocked, Install::Windows.go_back_blocked("0.1.0-rc.26", "0.27.0"));
        let s2 = node_api::install::UpdaterStatus { back_waits: held("0.1.0-rc.26"), ..s2 };
        std::fs::write(upd.join(node_api::install::UPDATER_STATUS_FILE), serde_json::to_vec(&s2).unwrap()).unwrap();
        reread(&c);
        let v = c.view();
        assert_eq!((v.go_back_by_updater, v.go_back_blocked.as_deref()), (false, Some(waits)));
        assert_eq!(c.ask_back("0.1.0-rc.26").unwrap_err(), waits);
        status(Some("0.1.0-rc.26"), wall_now());
        reread(&c);
        let v = c.view();
        assert!(v.go_back_by_updater && v.go_back_blocked.is_none(), "{v:?}");
        assert_eq!(
            c.ask_back("0.1.0-rc.25").unwrap_err(),
            "0.1.0-rc.25 isn't the release the updater goes back to from 0.27.0."
        );
        let (to, at) = c.ask_back("0.1.0-rc.26").unwrap();
        assert_eq!(to, "0.1.0-rc.26");
        let asked =
            node_api::install::BackAsked::parse(&std::fs::read(run.join(node_api::install::GO_BACK_FILE)).unwrap())
                .unwrap();
        assert_eq!((asked.to.as_str(), asked.from.as_str(), asked.asked_unix), ("0.1.0-rc.26", "0.27.0", at));
        assert!(c.ask_back("0.1.0-rc.26").unwrap_err().starts_with("Going back is already asked"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn update_now_never_offers_a_release_the_list_marks_unsafe_or_unsupported() {
        use node_api::install::Install;
        let d = dir("now-unsafe");
        let run = d.join("run-update");
        let mut next = release("0.1.0-rc.11", "test", 11);
        next.files =
            vec![ReleaseFile { name: "6529-Validator-0.1.0.dmg".into(), size: 5, sha256: releases::hex(&[1; 32]) }];
        let cur = release("0.1.0-rc.10", "test", 10);
        let s = Served::default();
        let files = Files::default();
        // The newest release, listed and marked unsafe at once: rc.10
        // offered it (its file in install_file) and downloaded it.
        let mut f = feed(2, vec![next.clone(), cur.clone()]);
        f.unsafe_versions
            .push(releases::UnsafeVersion { version: "0.1.0-rc.11".into(), reason: "Signs wrong.".into() });
        s.put(signed(&f, &SECRET));
        let c = checker(&s, &d, Some([10; 32])).with_downloader(Install::MacApp, run.clone(), Box::new(files.clone()));
        c.check();
        let v = c.view();
        assert!(v.newer && v.latest.as_deref() == Some("0.1.0-rc.11"), "{v:?}");
        assert_eq!(v.install_file, None, "Update now doesn't offer an unsafe release");
        let e = c.download().unwrap_err();
        assert!(e.contains("not to run") && e.contains("6529.io/validator"), "{e}");
        assert_eq!(c.view().download, None);
        // Below the list's minimum: the same.
        let mut f = feed(3, vec![next, cur]);
        f.min_supported = Some("0.1.0-rc.12".into());
        s.put(signed(&f, &SECRET));
        c.check();
        assert_eq!(c.view().install_file, None);
        assert!(c.download().is_err());
        // The sequence of a stale list still counts across a restart,
        // even though it can't authorize another download.
        f.sequence = 4;
        f.min_supported = None;
        f.published = "2000-01-01T00:00:00Z".into();
        s.put(signed(&f, &SECRET));
        assert_eq!(c.check().sequence, Some(4));
        assert_eq!(c.view().install_file, None);
        assert!(c.download().unwrap_err().contains("recent release list"));
        let again = checker(&s, &d, Some([10; 32])).with_downloader(Install::MacApp, run, Box::new(files));
        assert_eq!(again.view().sequence, Some(4));
        assert_eq!(again.view().install_file, None);
        assert!(again.download().is_err());
        assert!(may_install(&feed(1, vec![]), "0.1.0-rc.11"));
    }

    /// A plain-http server on 127.0.0.1 that serves `files` by path, as
    /// tools/testfeed/serve.py serves a test machine's feed; its port.
    fn serve_files(files: Vec<(&'static str, Vec<u8>)>) -> u16 {
        use std::io::{BufRead, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let mut first = String::new();
                let mut r = std::io::BufReader::new(s.try_clone().unwrap());
                let _ = r.read_line(&mut first);
                let mut line = String::new();
                while r.read_line(&mut line).is_ok_and(|n| n > 2) {
                    line.clear();
                }
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let (status, body) = match files.iter().find(|(p, _)| *p == path) {
                    Some((_, b)) => ("200 OK", b.clone()),
                    None => ("404 Not Found", Vec::new()),
                };
                let head = format!("HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = s.write_all(head.as_bytes()).and_then(|()| s.write_all(&body));
                let _ = s.shutdown(std::net::Shutdown::Write);
                let mut rest = Vec::new();
                let _ = std::io::Read::read_to_end(&mut s, &mut rest);
            }
        });
        port
    }

    /// The local feed of `list`, served on 127.0.0.1: its address.
    fn local_feed_of(list: &Feed) -> String {
        let (json, sig) = signed(list, &SECRET);
        let port = serve_files(vec![("/feed/releases.json", json), ("/feed/releases.json.sig", sig)]);
        format!("http://127.0.0.1:{port}/feed/releases.json")
    }

    /// A checker at `url` over `fetcher`, as `validator run` builds it.
    fn checker_over(fetcher: node_outbound::OutboundFetcher, url: String, d: &std::path::Path) -> UpdateChecker {
        UpdateChecker::new(Params {
            fetcher: Box::new(fetcher),
            url,
            dir: d.to_path_buf(),
            trust: trust(),
            software_id: Some([10; 32]),
            version: "0.1.0".into(),
            clock: Arc::new(ManualClock::at(1_793_620_800)),
            mainnet: true,
            check: true,
            auto: false,
        })
    }

    /// A test-feed build reads its list from a local feed over plain http,
    /// as a test machine serves it, and verifies it as any list. A home
    /// validator's Tor doesn't take it: the loopback goes direct.
    #[cfg(feature = "test-feed")]
    #[test]
    fn a_test_feed_build_reads_a_local_http_feed() {
        let d = dir("local-feed");
        let url = local_feed_of(&feed(7, vec![release("0.1.0-rc.11", "test", 11), release("0.1.0-rc.10", "test", 10)]));
        let config =
            node_api::Config::parse(&format!("[update]\nurl = \"{url}\"\ncheck = true\n")).unwrap().validate().unwrap();
        assert!(config.tor_fetches && config.update_url == url);
        let f = feed_fetcher(
            node_outbound::OutboundFetcher::new(crate::run::route_policy(&config)).with_timeout(FETCH_TIMEOUT),
        );
        let v = checker_over(f, url, &d).check();
        assert_eq!(
            (v.sequence, v.latest.as_deref(), v.error.as_deref()),
            (Some(7), Some("0.1.0-rc.11"), None),
            "{v:?}"
        );
        // Plain http from any other host: refused here too.
        for other in ["http://6529.io/validator/releases.json", "http://192.0.2.1:8080/releases.json"] {
            let e = node_api::Config::parse(&format!("[update]\nurl = \"{other}\"\n")).unwrap().validate();
            assert!(e.unwrap_err().contains("is not an https:// address"), "{other}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A release build takes no local feed: its settings refuse the
    /// address, and its fetcher refuses plain http from this computer.
    #[cfg(not(feature = "test-feed"))]
    #[test]
    fn a_release_build_refuses_a_local_http_feed() {
        let d = dir("no-local-feed");
        let url = local_feed_of(&feed(7, vec![release("0.1.0-rc.11", "test", 11), release("0.1.0-rc.10", "test", 10)]));
        let e = node_api::Config::parse(&format!("[update]\nurl = \"{url}\"\n")).unwrap().validate();
        assert!(e.unwrap_err().contains("is not an https:// address"));
        let home = node_api::Config::parse("").unwrap().validate().unwrap();
        let f = feed_fetcher(
            node_outbound::OutboundFetcher::new(crate::run::route_policy(&home)).with_timeout(FETCH_TIMEOUT),
        );
        let v = checker_over(f, url.clone(), &d).check();
        assert_eq!(v.sequence, None, "{v:?}");
        assert_eq!(
            v.error.as_deref(),
            Some(format!("the release list could not be reached ({url:?} is not an https:// URL)").as_str()),
            "refused before any connection: {v:?}"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The desktop app verifies the held list itself before Install and Go
    /// back, from `run/update/`, the one folder of the node's it may read on
    /// Windows: the list is there from the start, follows each newer list,
    /// and stays through the download folder's clearing.
    #[test]
    fn the_held_list_is_kept_where_the_app_reads_it() {
        use node_api::install::{Install, LIST_FILE};
        let d = dir("list-for-app");
        let run = d.join("run-update");
        let held_in = |path: &std::path::Path| {
            let bytes = std::fs::read(path).unwrap();
            let (j, s) = releases::envelope::decode(&bytes).unwrap();
            Held::verify(j, s, trust()).unwrap().feed.sequence
        };
        let s = Served::default();
        s.put(signed(&feed(2, vec![release("0.1.0-rc.11", "test", 11), release("0.1.0-rc.10", "test", 10)]), &SECRET));
        let c = checker(&s, &d, Some([10; 32]));
        c.check();
        assert!(!run.join(LIST_FILE).exists(), "no downloader, no copy");
        let c = c.with_downloader(Install::Windows, run.clone(), Box::new(Files::default()));
        assert_eq!(std::fs::read(run.join(LIST_FILE)).unwrap(), std::fs::read(d.join(HELD_FILE)).unwrap());
        s.put(signed(&feed(3, vec![release("0.1.0-rc.12", "test", 12), release("0.1.0-rc.10", "test", 10)]), &SECRET));
        c.check();
        assert_eq!(held_in(&run.join(LIST_FILE)), 3, "a newer list replaces it");
        // Cancel clears the folder but the records the app reads.
        std::fs::write(run.join("leftover.part"), b"x").unwrap();
        c.cancel_download();
        assert!(!run.join("leftover.part").exists());
        assert_eq!(held_in(&run.join(LIST_FILE)), 3);
        // A node started again over the folder keeps it too.
        let again =
            checker(&s, &d, Some([10; 32])).with_downloader(Install::Windows, run.clone(), Box::new(Files::default()));
        drop(again);
        assert_eq!(held_in(&run.join(LIST_FILE)), 3);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn update_rule19_disallows_an_old_setup_even_with_an_edited_network_setting() {
        use node_api::install::Install;
        const CUT: u64 = 1_797_897_600;
        let s = Served::default();
        let mut latest = release("0.31.17", "test", 17);
        latest.files[0].name = "6529-Validator-Setup-0.31.17-x64.exe".into();
        let mut f = feed(7, vec![latest, release("0.31.16", "test", 16)]);
        f.published = releases::time::format_utc(CUT - 10);
        f.min_supported = Some("0.31.17".into());
        f.deadline = Some(releases::time::format_utc(CUT));
        f.deadline_reason = Some("Install the next release.".into());
        s.put(signed(&f, &SECRET));
        for mainnet in [true, false] {
            for now in [CUT - 1, CUT] {
                let d = dir(&format!("rule19-setup-{mainnet}-{now}"));
                let mut c = checker_at(&s, &d, Some([16; 32]), now);
                c.p.mainnet = mainnet;
                let c = c.with_downloader(Install::Windows, d.join("run-update"), Box::new(Files::default()));
                let v = c.check();
                assert_eq!(v.deadline_unix, mainnet.then_some(CUT));
                assert_eq!(v.latest.as_deref(), Some("0.31.17"));
                assert_eq!(v.install_file.is_some(), now < CUT, "mainnet {mainnet}, now {now}");
            }
        }
    }

    /// Update now is the holder's own choice: the hold around the day's
    /// vote, which keeps automatic downloads off the vote's way, doesn't
    /// apply to it.
    #[test]
    fn update_now_isnt_held_around_the_vote() {
        use node_api::install::Install;
        // 23:30 UTC, in the hold before the next day's vote.
        let now = 1_793_620_800 / 86_400 * 86_400 + 86_400 - 30 * 60;
        assert!(crate::autodl::held_until(now).is_some());
        let d = dir("now-held");
        let image = b"the rc.11 disk image".to_vec();
        let mut next = release("0.1.0-rc.11", "test", 11);
        next.files = vec![ReleaseFile {
            name: "6529-Validator-0.1.0.dmg".into(),
            size: image.len() as u64,
            sha256: crate::download::tests_sha(&image),
        }];
        let s = Served::default();
        s.put(signed(&feed(2, vec![next, release("0.1.0-rc.10", "test", 10)]), &SECRET));
        let files = Files::default();
        files
            .0
            .lock()
            .unwrap()
            .push(("https://6529.io/validator/download/0.1.0-rc.11/6529-Validator-0.1.0.dmg".into(), image.clone()));
        let c = checker_at(&s, &d, Some([10; 32]), now).with_downloader(
            Install::MacApp,
            d.join("run-update"),
            Box::new(files.clone()),
        );
        c.check();
        let dl = c.download().unwrap().download.unwrap();
        assert_eq!(dl.version, "0.1.0-rc.11");
        let mut state = dl.state;
        for _ in 0..500 {
            state = c.view().download.unwrap().state;
            if state != node_api::status::FetchState::Downloading {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(state, node_api::status::FetchState::Ready);
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    mod personal_appimage {
        use super::*;
        use std::os::unix::fs::PermissionsExt;
        use updater_6529::appimage::AppImage;

        const A: &str = "0.31.17";
        const B: &str = "0.31.18";
        const C: &str = "0.31.19";

        fn bytes(version: &str) -> Vec<u8> {
            let mut b = b"\x7fELF\x02\x01\x01\0AI\x02\0\0\0\0\0\x02\0\x3e\0".to_vec();
            b.extend_from_slice(version.as_bytes());
            b
        }

        fn number(version: &str) -> u8 {
            version.rsplit('.').next().unwrap().parse().unwrap()
        }

        fn entry(version: &str) -> Release {
            let mut r = release(version, "test", number(version));
            r.files = vec![ReleaseFile {
                name: format!("6529-Validator-{version}-x86_64.AppImage"),
                sha256: crate::download::tests_sha(&bytes(version)),
                size: bytes(version).len() as u64,
            }];
            r
        }

        fn compact(version: &str) -> Release {
            let mut r = entry(version);
            r.files[0].name = "SHA256SUMS".into();
            r
        }

        struct Fixture {
            data: node_api::DataDir,
            app: PathBuf,
            config: PathBuf,
            served: Served,
        }

        impl Fixture {
            fn new(name: &str) -> Self {
                let root = dir(name);
                std::fs::create_dir_all(&root).unwrap();
                std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
                let data = node_api::DataDir::new(&root);
                let app = root.join("My Validator");
                std::fs::write(&app, bytes(A)).unwrap();
                std::fs::set_permissions(&app, std::fs::Permissions::from_mode(0o700)).unwrap();
                let config = root.join("selected.toml");
                std::fs::write(&config, "[update]\nauto = true\ncheck = true\n").unwrap();
                std::fs::write(data.config(), "[update]\nauto = false\n").unwrap();
                Self { data, app, config, served: Served::default() }
            }

            fn start(&self, version: &str) -> UpdateChecker {
                let files = Files::default();
                for v in [B, C] {
                    let url = format!("https://6529.io/validator/download/{v}/{}", entry(v).files[0].name);
                    files.0.lock().unwrap().push((url, bytes(v)));
                }
                let mut c = checker(&self.served, &self.data.update(), Some([number(version); 32]));
                c.p.version = version.into();
                c.set_auto(true);
                c.with_appimage(self.app.clone(), self.data.clone(), self.config.clone(), Box::new(files))
            }

            fn publish(&self, c: &UpdateChecker, list: Feed) {
                let seq = list.sequence;
                self.served.put(signed(&list, &SECRET));
                assert_eq!(c.check().sequence, Some(seq));
            }

            fn ready(&self) -> UpdateChecker {
                let c = self.start(A);
                self.publish(&c, feed(1, vec![entry(A)]));
                // The full proof must survive a restart after the list was compacted.
                self.publish(&c, feed(2, vec![entry(B), compact(A)]));
                drop(c);
                let c = self.start(A);
                download(&c);
                c
            }

            fn installed(&self, version: &str) {
                assert_eq!(std::fs::read(&self.app).unwrap(), bytes(version));
            }

            fn kept(&self) -> bool {
                AppImage::open(&self.app).unwrap().occupied().unwrap()
            }
        }

        impl Drop for Fixture {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(self.data.root());
            }
        }

        fn download(c: &UpdateChecker) {
            assert_eq!(c.view().install.as_deref(), Some("appimage"));
            c.download().unwrap();
            for _ in 0..500 {
                if c.view().download.is_some_and(|d| d.state == node_api::status::FetchState::Ready) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("the AppImage was not downloaded");
        }

        fn advance(c: &UpdateChecker, age: u64, sample: impl FnMut() -> Option<appimage::Sample>) {
            c.image.as_ref().unwrap().advance(c, c.dl.as_ref().unwrap(), Duration::from_secs(age), sample);
        }

        fn safe() -> Option<appimage::Sample> {
            Some(appimage::Sample { safe: true, healthy: true })
        }

        #[test]
        fn appimage_requires_the_current_signer_status_and_a_real_gap() {
            use appimage::Sample;
            use node_api::sm::auto::Gap;
            let f = Fixture::new("image-status");
            let now = 1_793_620_800 + 12 * 3600 - 60;
            let mut c = checker_at(&f.served, &f.data.update(), Some([number(A); 32]), now);
            c.p.version = A.into();
            f.publish(&c, feed(1, vec![entry(A)]));
            let mut s = crate::status::tests::sample();
            s.update = Some(c.view());
            s.release = A.into();
            s.now_unix = now;
            s.today = u32::try_from(now / 86_400).unwrap();
            s.role = node_api::status::ROLE_SIGNER.into();
            s.signing_paused = false;
            s.update_by_unix = None;
            s.alerts.clear();
            s.clock.health = "SYNCHRONIZED".into();
            s.restart_gap = Some(Gap::Safe);
            assert!(!Sample::from_status(&c, s.clone()).unwrap().safe, "one minute before the vote");
            s.signing_paused = true;
            let answer = Sample::from_status(&c, s.clone()).unwrap();
            assert!(answer.safe && answer.healthy);
            s.restart_gap = None;
            assert!(!Sample::from_status(&c, s.clone()).unwrap().safe);
            s.clock.health = "UNKNOWN".into();
            assert!(!Sample::from_status(&c, s.clone()).unwrap().healthy);
            s.now_unix -= 11;
            assert!(Sample::from_status(&c, s.clone()).is_none());
            s.now_unix = now;
            s.release = B.into();
            assert!(Sample::from_status(&c, s).is_none());
        }

        #[test]
        fn appimage_checks_the_effective_config_and_the_gap_again_after_staging() {
            let f = Fixture::new("image-gap");
            let c = f.ready();
            advance(&c, 30, safe);
            f.installed(A);
            c.set_auto(false);
            advance(&c, 125, safe);
            f.installed(A);
            c.set_auto(true);
            let mut count = 0;
            advance(&c, 125, || {
                count += 1;
                Some(appimage::Sample { safe: count == 1, healthy: true })
            });
            assert_eq!(count, 2);
            f.installed(A);
            let mut count = 0;
            advance(&c, 155, || {
                count += 1;
                if count == 2 {
                    std::fs::write(&f.config, "[update]\ncheck = false\n").unwrap();
                }
                safe()
            });
            assert_eq!(count, 2);
            f.installed(A);
            std::fs::write(&f.config, "[update]\ncheck = true\n").unwrap();
            c.set_release_too_old(Arc::new(|| true));
            advance(&c, 185, safe);
            f.installed(B);
            c.set_check(false);
            let v = c.view();
            assert!(v.auto.as_ref().unwrap().waiting_for.as_ref().unwrap().contains(B));
            assert!(v.install_file.is_none() && v.download.is_none());
            assert!(v.restart_step().is_some());
            assert!(auto_line(&v, None, 0).unwrap().contains("reopen"));
            let text = words(&v, None, 0, false);
            assert!(text.contains("reopen") && text.contains(&entry(B).files[0].sha256));
            assert!(!text.contains("Download it from") && !text.contains("Install it when it suits you"));
        }

        #[test]
        fn appimage_requires_two_minutes_of_good_answers_from_the_new_run() {
            let f = Fixture::new("image-health");
            let c = f.ready();
            advance(&c, 125, safe);
            f.installed(B);
            drop(c);
            let c = f.start(B);
            c.set_auto(false);
            assert!(c.view().auto.unwrap().blocked.is_none());
            c.set_auto(true);
            c.set_check(false);
            assert!(c.view().auto.unwrap().blocked.is_none());
            c.set_check(true);
            advance(&c, 400, safe);
            assert!(f.kept(), "the first answer is not two minutes of answers");
            advance(&c, 430, || None);
            advance(&c, 460, safe);
            advance(&c, 490, || Some(appimage::Sample { safe: true, healthy: false }));
            c.set_release_too_old(Arc::new(|| true));
            advance(&c, 520, safe);
            c.set_release_too_old(Arc::new(|| false));
            for age in [550, 580, 610, 640] {
                advance(&c, age, safe);
                assert!(f.kept());
            }
            advance(&c, 670, safe);
            assert!(!f.kept());
            f.installed(B);
        }

        #[test]
        fn update_rule19_appimage_rechecks_the_same_signed_list_when_the_clock_changes() {
            const CUT: u64 = 1_797_897_600;
            const BEFORE: &str = "0.31.16";
            let f = Fixture::new("rule19-image");
            std::fs::write(&f.app, bytes(BEFORE)).unwrap();
            let mut c = f.start(BEFORE);
            let clock = Arc::new(ManualClock::at(CUT - 1));
            c.p.clock = clock.clone();
            let mut list = feed(1, vec![entry(A), entry(BEFORE)]);
            list.published = releases::time::format_utc(CUT - 10);
            f.publish(&c, list);
            assert_eq!(c.view().install_file.unwrap().name, entry(A).files[0].name);
            clock.set(CUT);
            assert!(c.view().install_file.is_none());
            assert!(c.download().is_err_and(|why| why.contains("no longer follows the chain")));
            f.installed(BEFORE);
            let mut next = feed(2, vec![entry(B), compact(A), compact(BEFORE)]);
            next.published = releases::time::format_utc(CUT);
            f.publish(&c, next);
            assert_eq!(c.view().install_file.unwrap().name, entry(B).files[0].name);
        }

        #[test]
        fn recovery_policy_appimage_compact_history_cannot_override_a_newer_signed_minimum() {
            let f = Fixture::new("image-new-minimum");
            let c = f.ready();
            let mut count = 0;
            advance(&c, 125, || {
                count += 1;
                if count == 2 {
                    let mut newer = feed(3, vec![entry(B), compact(A)]);
                    newer.min_supported = Some(C.into());
                    f.publish(&c, newer);
                }
                safe()
            });
            assert_eq!(count, 2);
            f.installed(A);
            assert!(c.view().go_back.is_none());
            assert!(c.view().install_file.is_none());
            f.publish(&c, feed(4, vec![entry(C), compact(B), compact(A)]));
            download(&c);
            advance(&c, 155, safe);
            f.installed(C);
        }

        #[test]
        fn appimage_withdrawal_during_staging_aborts_and_a_newer_release_can_replace_it() {
            let f = Fixture::new("image-withdraw");
            let c = f.ready();
            let mut count = 0;
            advance(&c, 125, || {
                count += 1;
                if count == 2 {
                    f.publish(&c, feed(3, vec![entry(C), compact(B), compact(A)]));
                }
                safe()
            });
            assert_eq!(count, 2);
            f.installed(A);
            download(&c);
            advance(&c, 155, safe);
            f.installed(C);
        }

        #[test]
        fn appimage_reopening_drops_a_download_for_the_old_run_and_keeps_one_for_this_run() {
            let f = Fixture::new("image-new-run");
            let c = f.ready();
            advance(&c, 125, safe);
            f.installed(B);
            f.publish(&c, feed(3, vec![entry(C), compact(B), compact(A)]));
            download(&c);
            drop(c);
            // A downloaded C. B starts with the same target but a different predecessor.
            let c = f.start(B);
            assert!(c.view().download.is_none());
            assert!(f.kept());
            download(&c);
            drop(c);
            // B's own download survives a second restart.
            let c = f.start(B);
            assert_eq!(c.view().download.unwrap().version, C);
            advance(&c, 125, safe);
            f.installed(C);
            assert!(f.kept());
        }

        #[test]
        fn appimage_newer_fix_replaces_a_withdrawn_image_before_or_after_reopening() {
            for reopen in [false, true] {
                let f = Fixture::new(if reopen { "image-reopened" } else { "image-pending" });
                let mut c = f.ready();
                advance(&c, 125, safe);
                f.installed(B);
                if reopen {
                    drop(c);
                    c = f.start(B);
                    c.set_release_too_old(Arc::new(|| true));
                }
                let mut withdrawn = feed(3, vec![entry(B), compact(A)]);
                withdrawn
                    .unsafe_versions
                    .push(releases::feed::UnsafeVersion { version: B.into(), reason: "Use the next release.".into() });
                f.publish(&c, withdrawn.clone());
                assert!(f.kept());
                let v = c.view();
                assert!(v.install_file.is_none() && v.auto.unwrap().waiting_for.is_none());
                if !reopen {
                    c.set_check(false);
                    assert!(c.view().warning.unwrap().contains("Do not reopen"));
                    c.set_check(true);
                }
                let mut fixed = feed(4, vec![entry(C), compact(B), compact(A)]);
                fixed.unsafe_versions = withdrawn.unsafe_versions;
                fixed.releases[0].severity = Some("urgent".into());
                fixed.releases[0].reason = Some("Update today.".into());
                f.publish(&c, fixed);
                assert!(!c.view().urgent_without_step());
                if !reopen {
                    assert!(c.view().warning.unwrap().contains("Do not reopen"));
                    c.set_auto(false);
                    assert!(c.view().warning.unwrap().contains("Do not reopen"));
                    c.set_auto(true);
                }
                download(&c);
                if !reopen {
                    assert!(c.view().warning.unwrap().contains("Do not reopen"));
                }
                advance(&c, 155, safe);
                f.installed(C);
                assert!(f.kept());
                let v = c.view();
                assert!(v.warning.is_none());
                let text = words(&v, None, 0, false);
                assert!(text.contains("urgent update") && text.contains("reopen"));
                assert!(!text.contains("Download it from") && !text.contains("Install it as soon"));
                assert!(v.auto.unwrap().waiting_for.unwrap().contains(C));
            }
        }

        #[test]
        fn appimage_retires_only_the_superseded_receipt_after_a_successful_exchange() {
            use sha2::{Digest, Sha256};
            use updater_6529::Artifact;

            let f = Fixture::new("image-receipts");
            let c = f.ready();
            advance(&c, 125, safe);
            f.installed(B);
            let receipt = |app: &std::path::Path, version: &str| {
                let path = Sha256::digest(app.as_os_str().as_encoded_bytes());
                f.data.update().join(format!("appimage-{path:x}-{version}.previous"))
            };
            let old = receipt(&f.app, B);
            let other = receipt(&f.app.with_file_name("Other Validator"), B);
            std::fs::write(&other, A).unwrap();
            f.publish(&c, feed(3, vec![entry(C), compact(B), compact(A)]));
            download(&c);
            let mut checks = 0;
            advance(&c, 155, || {
                checks += 1;
                if checks == 1 {
                    safe()
                } else {
                    None
                }
            });
            assert_eq!(checks, 2);
            f.installed(B);
            assert_eq!(std::fs::read_to_string(&old).unwrap(), A);
            advance(&c, 185, safe);
            f.installed(C);
            assert!(!old.exists());
            assert_eq!(std::fs::read_to_string(&other).unwrap(), A);
            assert_eq!(std::fs::read_to_string(receipt(&f.app, C)).unwrap(), B);
            let before = &entry(B).files[0];
            let current = &entry(C).files[0];
            assert!(AppImage::open(&f.app).unwrap().can_restore(
                Artifact { size: current.size, sha256: &current.sha256 },
                Artifact { size: before.size, sha256: &before.sha256 },
            ));
        }

        #[test]
        fn appimage_full_recovery_folder_waits_before_retrying_the_same_file() {
            let f = Fixture::new("image-retained");
            let c = f.ready();
            advance(&c, 125, safe);
            f.installed(B);
            let folder = std::fs::read_dir(f.data.root())
                .unwrap()
                .flatten()
                .find(|e| e.file_name().to_string_lossy().starts_with(".6529-update-"))
                .unwrap()
                .path();
            for n in 1..=3 {
                std::fs::write(folder.join(format!("retained-{n}")), [n]).unwrap();
            }
            f.publish(&c, feed(3, vec![entry(C), compact(B), compact(A)]));
            download(&c);
            advance(&c, 155, safe);
            f.installed(B);
            let blocked = c.view().auto.unwrap().blocked.unwrap();
            advance(&c, 185, || panic!("the next tick must not start another copy"));
            assert!(blocked.contains("three older copies") && blocked.contains("download page"));
            f.installed(B);
            assert_eq!(std::fs::read(folder.join("previous")).unwrap(), bytes(A));
            std::fs::rename(folder.join("retained-3"), folder.join("backup")).unwrap();
            advance(&c, 155 + crate::autodl::RETRY, safe);
            f.installed(C);
            assert_eq!(std::fs::read(folder.join("retained-3")).unwrap(), bytes(A));
            assert_eq!(std::fs::read(folder.join("backup")).unwrap(), [3]);
        }

        #[test]
        fn appimage_a_newer_fix_can_replace_a_failed_download_without_waiting() {
            let f = Fixture::new("image-newer-after-failure");
            let c = f.ready();
            let lock = AppImage::open(&f.app).unwrap();
            advance(&c, 125, safe);
            f.installed(A);
            drop(lock);
            advance(&c, 155, || panic!("the failed file must wait"));
            f.publish(&c, feed(3, vec![entry(C), compact(B), compact(A)]));
            download(&c);
            advance(&c, 185, safe);
            f.installed(C);
        }

        #[test]
        fn appimage_without_a_signed_identity_for_the_current_file_stays_manual() {
            let f = Fixture::new("image-no-proof");
            let c = f.start(A);
            f.publish(&c, feed(1, vec![entry(B), compact(A)]));
            assert!(c.view().install_file.is_none());
            assert!(c.download().is_err());
            f.publish(&c, feed(2, vec![entry(B), entry(A)]));
            assert!(c.view().install_file.is_some());
            let mut changed = compact(A);
            changed.software_id = format!("0x{}", releases::hex(&[99; 32]));
            f.publish(&c, feed(3, vec![entry(B), changed]));
            assert!(c.view().install_file.is_none());
            assert!(c.download().is_err());
            f.installed(A);
        }
    }

    #[test]
    fn update_now_downloads_this_installs_file_of_the_newest_release() {
        use node_api::install::{DebArch, Install};
        let d = dir("now");
        let run = d.join("run-update");
        let image = b"the rc.11 disk image".to_vec();
        let mut next = release("0.1.0-rc.11", "test", 11);
        next.files = vec![
            ReleaseFile {
                name: "6529-Validator-0.1.0.dmg".into(),
                size: image.len() as u64,
                sha256: crate::download::tests_sha(&image),
            },
            ReleaseFile { name: "6529-Validator-Setup-0.1.0-x64.exe".into(), size: 5, sha256: releases::hex(&[1; 32]) },
        ];
        let s = Served::default();
        let mut cur = release("0.1.0-rc.10", "test", 10);
        cur.files.push(ReleaseFile {
            name: "6529-Validator-0.1.0.dmg".into(),
            size: 7,
            sha256: releases::hex(&[10; 32]),
        });
        s.put(signed(&feed(2, vec![next, cur]), &SECRET));
        let files = Files::default();
        files
            .0
            .lock()
            .unwrap()
            .push(("https://6529.io/validator/download/0.1.0-rc.11/6529-Validator-0.1.0.dmg".into(), image.clone()));
        let c = checker(&s, &d, Some([10; 32])).with_downloader(Install::MacApp, run.clone(), Box::new(files.clone()));
        // Nothing to download before a list names a newer release.
        assert_eq!(c.view().install.as_deref(), Some("mac"));
        assert_eq!(c.download().unwrap_err(), "This is the newest release, so there is nothing to download.");
        c.check();
        let v = c.view();
        assert_eq!(v.install_file.as_ref().map(|f| f.name.as_str()), Some("6529-Validator-0.1.0.dmg"));
        assert_eq!(v.download, None);
        let v = c.download().unwrap();
        let dl = v.download.unwrap();
        assert_eq!((dl.version.as_str(), dl.name.as_str()), ("0.1.0-rc.11", "6529-Validator-0.1.0.dmg"));
        let mut ready = None;
        for _ in 0..500 {
            let d = c.view().download.unwrap();
            if d.state != node_api::status::FetchState::Downloading {
                ready = Some(d);
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let ready = ready.expect("the download ended");
        assert_eq!(ready.state, node_api::status::FetchState::Ready, "{ready:?}");
        assert_eq!(std::fs::read(run.join("6529-Validator-0.1.0.dmg")).unwrap(), image);
        let r = node_api::install::Ready::parse(&std::fs::read(run.join("ready.json")).unwrap()).unwrap();
        assert_eq!((r.from.as_str(), r.version.as_str()), ("0.1.0-rc.10", "0.1.0-rc.11"));
        // rc.10's own file of this kind, as the list gives it: the app's
        // check of the copy it keeps for going back.
        let prev = r.previous.unwrap();
        assert_eq!((prev.name.as_str(), prev.size), ("6529-Validator-0.1.0.dmg", 7));
        assert_eq!(prev.sha256, releases::hex(&[10; 32]));
        let kept = node_api::install::Previous::parse(&std::fs::read(run.join("previous.json")).unwrap()).unwrap();
        assert_eq!((kept.version.as_str(), kept.file.clone()), ("0.1.0-rc.10", prev.clone()));
        // After a restart on the same release, it is still ready.
        let again =
            checker(&s, &d, Some([10; 32])).with_downloader(Install::MacApp, run.clone(), Box::new(files.clone()));
        assert_eq!(again.view().download.map(|d| d.state), Some(node_api::status::FetchState::Ready));
        // Once rc.11 runs (the list names it as this build): removed.
        let after =
            checker(&s, &d, Some([11; 32])).with_downloader(Install::MacApp, run.clone(), Box::new(files.clone()));
        assert_eq!(after.view().download, None);
        assert!(!run.join("ready.json").exists() && !run.join("6529-Validator-0.1.0.dmg").exists());
        // ... but the release before stays known, for Go back, which the
        // list allows (listed, not unsafe, no min_supported).
        assert!(run.join("previous.json").exists());
        assert_eq!(after.view().go_back.as_deref(), Some("0.1.0-rc.10"));
        assert_eq!(again.view().go_back, None, "never to the release that runs");
        // A Pi's .deb isn't in this release: the download page instead.
        let pi =
            checker(&s, &d, Some([10; 32])).with_downloader(Install::Deb(DebArch::Arm64), run.clone(), Box::new(files));
        assert_eq!(pi.view().install_file, None);
        let e = pi.download().unwrap_err();
        assert!(e.starts_with("6529's release list names no file this validator can install by itself."), "{e}");
        // A build that updates by hand.
        let hand = checker(&s, &d, Some([10; 32]));
        assert_eq!(hand.view().install, None);
        assert!(hand.download().unwrap_err().starts_with("This validator updates by hand."));
        let _ = std::fs::remove_dir_all(&d);
    }

    // ------------------------------------------------- release notes --

    /// The list from `served`, and each release's NOTES.md by URL.
    #[derive(Clone, Default)]
    struct WithNotes {
        list: Served,
        notes: Files,
        /// The notes files asked for.
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Fetcher for WithNotes {
        fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
            if r.url.ends_with("/NOTES.md") {
                self.asked.lock().unwrap().push(r.url.clone());
                self.notes.fetch(r)
            } else {
                self.list.fetch(r)
            }
        }
    }

    fn noted(version: &str, n: u8) -> Release {
        let mut r = release(version, "test", n);
        let text = notes_text(version);
        r.files.push(ReleaseFile {
            name: releases::notes::NOTES_FILE.into(),
            size: text.len() as u64,
            sha256: crate::download::tests_sha(&text),
        });
        r
    }

    fn notes_text(version: &str) -> Vec<u8> {
        format!("# 6529 validator {version}\n\n## Fixed\n\n- One thing in {version}.\n").into_bytes()
    }

    fn noted_checker(f: &WithNotes, d: &std::path::Path, software_id: Option<[u8; 32]>) -> UpdateChecker {
        UpdateChecker::new(Params {
            fetcher: Box::new(f.clone()),
            url: "https://6529.io/validator/releases.json".into(),
            dir: d.to_path_buf(),
            trust: trust(),
            software_id,
            version: "0.1.0".into(),
            clock: Arc::new(ManualClock::at(1_793_620_800)),
            mainnet: true,
            check: true,
            auto: false,
        })
    }

    #[test]
    fn a_check_that_holds_a_list_fetches_the_offered_releases_notes_beside_their_files() {
        let d = dir("notes-round");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13), noted("0.1.0-rc.12", 12)]), &SECRET));
        f.notes
            .0
            .lock()
            .unwrap()
            .push(("https://6529.io/validator/download/0.1.0-rc.13/NOTES.md".into(), notes_text("0.1.0-rc.13")));
        let c = noted_checker(&f, &d, Some([12; 32]));
        assert!(!c.notes_due.load(Ordering::SeqCst));
        c.check();
        assert!(c.notes_due.swap(false, Ordering::SeqCst), "a check that holds a list makes a round due");
        c.notes_round(&AtomicBool::new(false));
        let v = c.releases().unwrap();
        assert_eq!((v.current.as_str(), v.listed, v.sequence), ("0.1.0-rc.12", true, Some(5)));
        assert_eq!(v.releases[0].full, node_api::status::NOTES_HELD);
        assert_eq!(v.releases[0].text.as_deref().map(str::as_bytes), Some(notes_text("0.1.0-rc.13").as_slice()));
        // rc.12's isn't offered there (404): its summary, and why.
        assert_eq!(v.releases[1].full, node_api::status::NOTES_FAILED);
        assert_eq!(v.releases[1].why.as_deref(), Some("6529.io doesn't offer them"));
        assert!(d.join("notes").join("0.1.0-rc.13.md").exists());
        // The notes words for the CLI: the full notes as written, or the
        // summary and why.
        assert_eq!(notes_words(&v.releases[0], true).as_bytes(), notes_text("0.1.0-rc.13").as_slice());
        assert_eq!(
            notes_words(&v.releases[1], true),
            "0.1.0-rc.12 (2026-11-02)\n\nFaster joining over Tor.\n\nCouldn't get the full notes: 6529.io doesn't offer \
             them.\nRelease notes: https://6529.io/validator/releases#0.1.0-rc.12\n"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn whats_new_shows_once_after_an_update_and_only_the_running_node_keeps_it() {
        let d = dir("whats-new");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13), noted("0.1.0-rc.12", 12)]), &SECRET));
        // rc.12 ran here: it held a list, and kept no record.
        let before = noted_checker(&f, &d, Some([12; 32]));
        before.check();
        drop(before);
        std::fs::remove_file(d.join(crate::notes::whats_new::FILE)).unwrap();
        // `validator update check` on rc.13: shows nothing, keeps nothing.
        let cli = noted_checker(&f, &d, Some([13; 32]));
        assert_eq!(cli.view().whats_new, None);
        assert!(!d.join(crate::notes::whats_new::FILE).exists());
        drop(cli);
        // The node on rc.13 after the update.
        let c = noted_checker(&f, &d, Some([13; 32]));
        c.start_keeping();
        let w = c.view().whats_new.expect("What's new after the update");
        assert_eq!((w.version.as_str(), w.releases.clone()), ("0.1.0-rc.13", vec!["0.1.0-rc.13".to_string()]));
        assert!(d.join(crate::notes::whats_new::FILE).exists());
        // Shown until closed; closed, it stays closed across a restart.
        assert!(c.view().whats_new.is_some());
        assert_eq!(c.whats_new_seen("0.1.0-rc.13").whats_new, None);
        drop(c);
        let again = noted_checker(&f, &d, Some([13; 32]));
        again.start_keeping();
        assert_eq!(again.view().whats_new, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_fresh_install_shows_no_whats_new() {
        let d = dir("whats-new-fresh");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13)]), &SECRET));
        let c = noted_checker(&f, &d, Some([13; 32]));
        c.start_keeping();
        c.check();
        assert_eq!(c.view().whats_new, None);
        let kept =
            crate::notes::whats_new::parse(&std::fs::read(d.join(crate::notes::whats_new::FILE)).unwrap()).unwrap();
        assert_eq!((kept.ran.as_deref(), kept.due), (Some("0.1.0-rc.13"), None));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_build_the_list_does_not_name_shows_no_whats_new() {
        let d = dir("whats-new-unlisted");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13)]), &SECRET));
        noted_checker(&f, &d, Some([12; 32])).check();
        // As rc.12 left it: a list, no record.
        std::fs::remove_file(d.join(crate::notes::whats_new::FILE)).unwrap();
        // A development build, then a release build the list doesn't name.
        for id in [None, Some([99; 32])] {
            let c = noted_checker(&f, &d, id);
            c.start_keeping();
            assert_eq!(c.view().whats_new, None);
        }
        assert!(!d.join(crate::notes::whats_new::FILE).exists(), "nothing to keep: no record, a list held");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_fresh_install_named_only_by_a_later_list_shows_no_whats_new() {
        let d = dir("whats-new-later");
        let f = WithNotes::default();
        // The first start: no list, then one that doesn't name this build.
        let first = noted_checker(&f, &d, Some([14; 32]));
        first.start_keeping();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13)]), &SECRET));
        first.check();
        assert_eq!(first.view().whats_new, None);
        drop(first);
        // A later start, with a list that names it.
        f.list.put(signed(&feed(6, vec![noted("0.1.0-rc.14", 14), noted("0.1.0-rc.13", 13)]), &SECRET));
        let later = noted_checker(&f, &d, Some([14; 32]));
        later.start_keeping();
        later.check();
        assert_eq!(later.view().whats_new, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_that_cant_be_read_shows_no_card_and_stays_as_it_is() {
        let d = dir("whats-new-frozen");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13), noted("0.1.0-rc.12", 12)]), &SECRET));
        noted_checker(&f, &d, Some([12; 32])).check();
        let later = br#"{"format":2,"ran":"0.1.0-rc.14"}"#;
        std::fs::write(d.join(crate::notes::whats_new::FILE), later).unwrap();
        let c = noted_checker(&f, &d, Some([13; 32]));
        c.start_keeping();
        assert_eq!(c.view().whats_new, None);
        assert_eq!(c.whats_new_seen("0.1.0-rc.13").whats_new, None);
        assert_eq!(std::fs::read(d.join(crate::notes::whats_new::FILE)).unwrap(), later.to_vec());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_scheduler_fetches_no_notes_while_the_check_is_off() {
        let d = dir("notes-off");
        let f = WithNotes::default();
        f.list.put(signed(&feed(5, vec![noted("0.1.0-rc.13", 13), noted("0.1.0-rc.12", 12)]), &SECRET));
        f.notes
            .0
            .lock()
            .unwrap()
            .push(("https://6529.io/validator/download/0.1.0-rc.13/NOTES.md".into(), notes_text("0.1.0-rc.13")));
        let c = noted_checker(&f, &d, Some([12; 32]));
        c.check();
        c.set_check(false);
        let stop = AtomicBool::new(false);
        c.tick(&stop, None);
        assert!(f.asked.lock().unwrap().is_empty(), "no notes asked for while the check is off");
        assert_eq!(c.releases().unwrap().releases[0].full, node_api::status::NOTES_OFF);
        // On again: the next pass fetches them, once a check makes a round due.
        c.set_check(true);
        c.notes_due.store(true, Ordering::SeqCst);
        c.tick(&stop, None);
        assert_eq!(c.releases().unwrap().releases[0].full, node_api::status::NOTES_HELD);
        assert_eq!(f.asked.lock().unwrap().len(), 2, "rc.13's and rc.12's");
        // The update view lists no notes file among the downloads.
        assert!(c.view().files.iter().all(|x| x.name != releases::notes::NOTES_FILE));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `validator status` with the validator stopped says no more of the
    /// updater than the last run's page did: a line that run's status,
    /// written well after it, didn't show stays hidden.
    #[test]
    fn a_stopped_validators_status_hides_what_its_last_run_hid() {
        let r = node_api::install::UpdaterResult {
            format: node_api::install::UPDATER_FORMAT,
            outcome: node_api::sm::auto::Outcome::Failed,
            from: "0.1.0-rc.21".into(),
            to: "0.1.0-rc.23".into(),
            at_unix: 1_000,
            line: node_api::sm::auto::not_allowed_line("0.1.0-rc.21", "0.1.0-rc.23"),
            asked: false,
        };
        let mut last = crate::status::tests::sample();
        // Its protocol time says nothing: a test network's runs fast.
        last.now_unix = u64::MAX;
        let mut written = 1_000 + SEEN_AFTER;
        last.update = Some(UpdateView { auto: Some(node_api::status::AutoView::default()), ..UpdateView::default() });
        assert!(hidden_by_last_run(&r, &last, written), "written after it, no line shown");
        // Written before the run could have read it: the line shows.
        written -= 1;
        assert!(!hidden_by_last_run(&r, &last, written));
        written += 1;
        // A status that showed it, or one with no automatic updates: shows.
        let shown = node_api::status::AutoResultView {
            outcome: node_api::status::AUTO_FAILED.into(),
            from: r.from.clone(),
            to: r.to.clone(),
            at_unix: r.at_unix,
            line: r.line.clone(),
            asked: false,
        };
        last.update = Some(UpdateView {
            auto: Some(node_api::status::AutoView { last: Some(shown), ..Default::default() }),
            ..UpdateView::default()
        });
        assert!(!hidden_by_last_run(&r, &last, written));
        last.update = Some(UpdateView::default());
        assert!(!hidden_by_last_run(&r, &last, written));
        last.update = None;
        assert!(!hidden_by_last_run(&r, &last, written));
    }
}
