//! Release notes in the app (`docs/releases-feed.md`, section 9).
//!
//! - **Fetched by the validator, never the page.** Each release lists its
//!   full notes as a file, [`NOTES_FILE`], beside its other files. After
//!   each check that holds a list (the first comes 15 to 75 seconds after
//!   start, once Tor can connect) and after a newer list from a peer, the
//!   release check fetches the missing files of the releases offered to
//!   this build, newest first, at most [`PER_ROUND`] a round. It uses its
//!   own fetcher (through Tor at home, failing closed without it; direct in
//!   a rack), reads at most the listed size, and fetches nothing while the
//!   check is off, a round in progress included. A failure raises no alert:
//!   that release shows its summary.
//! - **Tried again** at the next round when the network or the disk failed
//!   (no connection, Tor not ready, a busy or failing server, a full disk).
//!   A file 6529.io doesn't offer, or one that doesn't match the list, is
//!   tried again once a newer list is held, and the newest release's after
//!   [`RETRY_AFTER_SECS`] too (6529.io serves only the newest release's
//!   files; its notes may come a little after the list): one request an
//!   hour at most.
//! - **Kept** in `<data>/update/notes/<version>.md`, each written in one
//!   step. Files for versions the held list no longer names are removed.
//! - **Checked on every read** ([`releases::notes::check`]) against the
//!   held list: a file changed on disk is never served, and the next round
//!   fetches it again.
//! - **What's new** ([`whats_new`]): once after an update, until the holder
//!   closes it, kept in `<data>/update/`[`whats_new::FILE`].

use crate::update::Save;
use compare::transport::{FetchError, Fetcher, Method, Request, GENERIC_USER_AGENT};
use node_api::status::{
    ReleaseNotesView, ReleasesView, NOTES_FAILED, NOTES_HELD, NOTES_NONE, NOTES_OFF, NOTES_WAITING,
};
use releases::feed::{ReleaseFile, STABLE};
use releases::notes::{check, file_of, MAX_NOTES_BYTES, NOTES_FILE};
use releases::{Feed, Release};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The folder in `<data>/update/` the notes are kept in.
pub const NOTES_DIR: &str = "notes";

/// Files fetched in one round, at most.
pub const PER_ROUND: usize = 8;

/// The newest release's file, when 6529.io didn't offer it or it didn't
/// match, is tried again after this long (wall-clock seconds): before
/// Install is when a holder reads it.
pub const RETRY_AFTER_SECS: u64 = 3600;

/// The releases `feed` offers to a build on `channel` (its own channel and
/// stable), newest first.
pub fn offered<'a>(feed: &'a Feed, channel: &str) -> Vec<&'a Release> {
    let mut v: Vec<&Release> = feed.releases.iter().filter(|r| r.channel == STABLE || r.channel == channel).collect();
    v.sort_by_key(|r| std::cmp::Reverse(r.version()));
    v
}

/// The file name a version's notes are kept under, for a version a file
/// name can carry as it is.
fn kept_name(version: &str) -> Option<String> {
    node_api::install::safe_name(version).then(|| format!("{version}.md"))
}

/// Whether a fetch's failure is the network's or the server's for now, and
/// worth trying again at the next round.
fn passing(e: &FetchError) -> bool {
    matches!(e, FetchError::Transport(_) | FetchError::Status(429 | 500..=599))
}

/// The fetch's failure in plain words, after "Couldn't get the full notes: ".
fn fetch_words(e: &FetchError, host: &str) -> String {
    match e {
        FetchError::Status(404) => format!("{host} doesn't offer them"),
        FetchError::Status(s) => format!("{host} answered HTTP {s}"),
        FetchError::TooLarge { .. } => "they were larger than 6529's release list says".into(),
        FetchError::Transport(t) if t.contains("Tor client is not running") => {
            "Tor isn't connected yet, and this validator fetches nothing without it".into()
        }
        FetchError::Transport(_) => format!("{host} could not be reached"),
        FetchError::NotHttps(_) => format!("{host} sent this validator to an address that isn't https"),
        _ => "this validator couldn't ask for them".into(),
    }
}

/// A fetch that failed: for which file, under which list, when, why, and
/// whether it passes (tried again at the next round).
#[derive(Clone, Debug)]
struct Failed {
    sha256: String,
    sequence: u64,
    wall: u64,
    why: String,
    passing: bool,
}

/// The release check's notes: the folder they are kept in, and the fetches
/// that failed (not kept across restarts: each start tries once more).
pub struct Notes {
    dir: PathBuf,
    failed: Mutex<HashMap<String, Failed>>,
}

impl Notes {
    /// The notes kept in `<update_dir>/`[`NOTES_DIR`].
    pub fn new(update_dir: &Path) -> Self {
        Notes { dir: update_dir.join(NOTES_DIR), failed: Mutex::default() }
    }

    fn failed(&self) -> std::sync::MutexGuard<'_, HashMap<String, Failed>> {
        self.failed.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// `r`'s full notes as kept, checked against its entry in the list now.
    pub fn read(&self, r: &Release) -> Option<String> {
        let f = file_of(r)?;
        let path = self.dir.join(kept_name(&r.version)?);
        // A file far larger than any notes is not read whole.
        if std::fs::metadata(&path).ok()?.len() > MAX_NOTES_BYTES {
            return None;
        }
        let bytes = std::fs::read(&path).ok()?;
        match check(&bytes, f) {
            Ok(text) => Some(text.to_string()),
            Err(e) => {
                tracing::debug!("the notes kept for {} are not shown: {e}", r.version);
                None
            }
        }
    }

    /// The releases to fetch now, newest first, at most [`PER_ROUND`]:
    /// offered to this build (`offered`, newest first, from the list of
    /// `sequence`), listing a notes file within [`MAX_NOTES_BYTES`], not
    /// kept, and not held back by a failure (see the module's "Tried
    /// again").
    pub fn wanted<'a>(
        &self,
        offered: &[&'a Release],
        sequence: u64,
        now_wall: u64,
    ) -> Vec<(&'a Release, &'a ReleaseFile)> {
        let failed = self.failed().clone();
        let newest = offered.first().map(|r| r.version.as_str());
        offered
            .iter()
            .filter_map(|r| Some((*r, file_of(r).filter(|f| f.size <= MAX_NOTES_BYTES)?)))
            .filter(|(r, f)| {
                !failed.get(&r.version).is_some_and(|x| {
                    let waits = if Some(r.version.as_str()) == newest {
                        now_wall < x.wall.saturating_add(RETRY_AFTER_SECS)
                    } else {
                        true
                    };
                    !x.passing && x.sha256 == f.sha256 && x.sequence == sequence && waits
                })
            })
            .filter(|(r, _)| kept_name(&r.version).is_some() && self.read(r).is_none())
            .take(PER_ROUND)
            .collect()
    }

    /// One round: fetches each [`Notes::wanted`] file from beside the
    /// release's other files (`node_api::install::file_url` of
    /// `list_url`), checks it, keeps it with `save`, then removes the files
    /// of versions `feed` no longer names. Stops at the first fetch that
    /// can't reach the host, and as soon as `go` says no (the release
    /// check turned off, or the node stopping). Returns how many it kept.
    #[allow(clippy::too_many_arguments)]
    pub fn round(
        &self,
        fetcher: &dyn Fetcher,
        list_url: &str,
        feed: &Feed,
        channel: &str,
        save: &Save,
        go: &dyn Fn() -> bool,
        now_wall: u64,
    ) -> usize {
        let offered = offered(feed, channel);
        let mut kept = 0;
        for (r, f) in self.wanted(&offered, feed.sequence, now_wall) {
            if !go() {
                break;
            }
            let Some(url) = node_api::install::file_url(list_url, &r.version, NOTES_FILE) else { continue };
            let host = crate::config::origin(&url);
            let host = host.split_once("://").map_or(host.as_str(), |(_, h)| h).to_string();
            let request = Request {
                method: Method::Get,
                url: url.clone(),
                user_agent: GENERIC_USER_AGENT.into(),
                max_bytes: f.size,
            };
            let result = fetcher.fetch(&request);
            let unreachable = matches!(result, Err(FetchError::Transport(_)));
            let mut passes = matches!(&result, Err(e) if passing(e));
            let outcome = result
                .map_err(|e| {
                    tracing::info!("release notes: fetching {url}: {e}");
                    fetch_words(&e, &host)
                })
                .and_then(|bytes| {
                    let checked = check(&bytes, f).map(|_| ()).map_err(|e| e.to_string());
                    checked.map(|()| bytes)
                })
                .and_then(|bytes| {
                    let name = kept_name(&r.version).unwrap_or_default();
                    save(&self.dir, &name, &bytes).map_err(|e| {
                        // The folder only in the log: the page's words go to
                        // read-only sessions too, and a path can name a user.
                        tracing::warn!("release notes: {} couldn't be saved in {}: {e}", r.version, self.dir.display());
                        passes = true;
                        "they couldn't be saved on this computer".to_string()
                    })
                });
            match outcome {
                Ok(()) => {
                    self.failed().remove(&r.version);
                    tracing::info!("release notes: kept the notes of {}", r.version);
                    kept += 1;
                }
                Err(why) => {
                    tracing::info!("release notes: {} not kept: {why}", r.version);
                    // The network or the disk: tried again at the next round,
                    // so a slow Tor start doesn't hold the notes back.
                    let x = Failed {
                        sha256: f.sha256.clone(),
                        sequence: feed.sequence,
                        wall: now_wall,
                        why,
                        passing: passes,
                    };
                    self.failed().insert(r.version.clone(), x);
                }
            }
            if unreachable {
                break;
            }
        }
        self.prune(feed);
        kept
    }

    /// Removes the notes of versions `feed` no longer names, and what an
    /// interrupted save left more than an hour ago.
    fn prune(&self, feed: &Feed) {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return };
        let hour_ago = std::time::SystemTime::now().checked_sub(std::time::Duration::from_secs(3600));
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            let path = e.path();
            if !path.is_file() {
                continue;
            }
            let stale = if name.starts_with('.') {
                e.metadata().and_then(|m| m.modified()).ok().zip(hour_ago).is_some_and(|(m, h)| m < h)
            } else {
                name.strip_suffix(".md").is_some_and(|v| !feed.releases.iter().any(|r| r.version == v))
            };
            if stale {
                let _ = std::fs::remove_file(&path);
            }
        }
    }

    /// `GET /api/v1/releases`: every release `feed` offers to the build
    /// (`current`, `listed`, `channel`), newest first, each with its notes
    /// as kept and checked now, and whether it is newer than `current`.
    /// `check`: the release check is on.
    pub fn view(&self, feed: Option<&Feed>, current: &str, listed: bool, channel: &str, check: bool) -> ReleasesView {
        let failed = self.failed().clone();
        let running = releases::Version::parse(current).ok();
        let releases = feed
            .map(|feed| {
                offered(feed, channel)
                    .into_iter()
                    .map(|r| {
                        let text = self.read(r);
                        let fail = failed.get(&r.version).filter(|x| file_of(r).is_some_and(|f| f.sha256 == x.sha256));
                        let full = match (&text, file_of(r)) {
                            (Some(_), _) => NOTES_HELD,
                            (None, None) => NOTES_NONE,
                            (None, Some(f)) if f.size > MAX_NOTES_BYTES => NOTES_FAILED,
                            // The check off: a passing failure from before
                            // it was turned off is no news.
                            (None, Some(_)) if !check && fail.is_none_or(|x| x.passing) => NOTES_OFF,
                            (None, Some(_)) if fail.is_some() => NOTES_FAILED,
                            (None, Some(_)) if !check => NOTES_OFF,
                            (None, Some(_)) => NOTES_WAITING,
                        };
                        let why = match full {
                            NOTES_FAILED => fail.map(|x| x.why.clone()).or_else(|| {
                                file_of(r).map(|f| releases::notes::NotesError::TooLarge(f.size).to_string())
                            }),
                            _ => None,
                        };
                        ReleaseNotesView {
                            version: r.version.clone(),
                            channel: r.channel.clone(),
                            date: r.date.clone(),
                            severity: r.is_urgent().then(|| r.severity.clone()).flatten(),
                            reason: r.reason.clone(),
                            summary: r.notes.clone(),
                            notes_url: r.notes_url.clone(),
                            full: full.into(),
                            text,
                            why,
                            newer: running.as_ref().is_some_and(|c| r.version() > *c),
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        ReleasesView {
            current: current.to_string(),
            listed,
            channel: channel.to_string(),
            sequence: feed.map(|f| f.sequence),
            releases,
        }
    }
}

/// What's new: once after an update, until the holder closes it.
///
/// One typed state ([`Record`]), kept in `<data>/update/`[`FILE`], and a
/// pure [`step`]. The release check applies [`Event::Running`] whenever the
/// held list names the running build, and [`Event::Seen`] when the holder
/// closes the card. Every event has a defined result: closing a card that
/// is no longer due (a second window, a page left open) changes nothing.
pub mod whats_new {
    use super::offered;
    use node_api::status::WhatsNewView;
    use releases::{Feed, Version};
    use serde::{Deserialize, Serialize};

    /// The record's file in `<data>/update/`.
    pub const FILE: &str = "whats-new.json";
    /// [`Record::format`].
    pub const FORMAT: u32 = 1;

    /// What the validator keeps.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Record {
        /// [`FORMAT`].
        pub format: u32,
        /// The release this validator last ran, as the list named it.
        pub ran: Option<String>,
        /// What's new still to show.
        pub due: Option<Due>,
        /// The newest release whose What's new was closed: no card shows
        /// for it or an older one again (after Go back and forward).
        #[serde(default)]
        pub seen: Option<String>,
    }

    impl Default for Record {
        fn default() -> Self {
            Record { format: FORMAT, ran: None, due: None, seen: None }
        }
    }

    /// What's new to show: the release it is for, and what it covers: the
    /// releases after `from` (the release this validator ran before), or,
    /// when that isn't known, from `first` on.
    #[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Due {
        /// The release updated to.
        pub version: String,
        /// The release before, when known.
        pub from: Option<String>,
        /// The oldest release the card covers when `from` isn't known.
        pub first: String,
    }

    /// What happens to the record.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Event<'a> {
        /// The held list names the running build as `version`.
        /// `ran_before`: this data folder held a release list when the
        /// node started, so a release ran here before (releases before
        /// 0.1.0-rc.13 kept no record).
        Running {
            /// The running release.
            version: &'a str,
            /// A release ran here before.
            ran_before: bool,
        },
        /// The holder closed What's new for `version`.
        Seen {
            /// The release the card was for.
            version: &'a str,
        },
    }

    fn newer(a: &str, b: &str) -> bool {
        matches!((Version::parse(a), Version::parse(b)), (Ok(a), Ok(b)) if a > b)
    }

    /// The record after `e`.
    ///
    /// - **Running a release it ran last:** nothing changes.
    /// - **An update** (a newer release than it ran last): What's new in
    ///   it, since the one it ran before, or since an earlier update's when
    ///   that card was never closed; none for a release whose card was
    ///   closed before, or an older one.
    /// - **Go back** (an older release), or a version that can't be
    ///   compared: no card.
    /// - **No record:** a card for the running release alone when a
    ///   release ran here before (the update to 0.1.0-rc.13 itself), none
    ///   on a fresh install. A fresh install where `validator update check`
    ///   ran before the first start holds a list too, and shows the running
    ///   release's notes once.
    /// - **Seen:** the card for that release goes, and it is remembered;
    ///   any other card is kept.
    pub fn step(r: &Record, e: Event<'_>) -> Record {
        match e {
            Event::Running { version, ran_before } => {
                // Closed before: a card for that release or an older one.
                let closed = r
                    .seen
                    .as_deref()
                    .is_some_and(|s| matches!((Version::parse(version), Version::parse(s)), (Ok(v), Ok(s)) if v <= s));
                let due = match r.ran.as_deref() {
                    Some(old) if old == version => return r.clone(),
                    Some(_) if closed => None,
                    Some(old) if newer(version, old) => Some(match &r.due {
                        Some(d) => Due { version: version.to_string(), from: d.from.clone(), first: d.first.clone() },
                        None => Due {
                            version: version.to_string(),
                            from: Some(old.to_string()),
                            first: version.to_string(),
                        },
                    }),
                    Some(_) => None,
                    None if ran_before && !closed => {
                        Some(Due { version: version.to_string(), from: None, first: version.to_string() })
                    }
                    None => None,
                };
                Record { ran: Some(version.to_string()), due, ..r.clone() }
            }
            Event::Seen { version } => match &r.due {
                Some(d) if d.version == version => {
                    let seen = match r.seen.as_deref() {
                        Some(s) if !newer(version, s) => Some(s.to_string()),
                        _ => Some(version.to_string()),
                    };
                    Record { due: None, seen, ..r.clone() }
                }
                _ => r.clone(),
            },
        }
    }

    /// The card `r` calls for, with the releases `feed` offers on
    /// `channel` that it covers, newest first. `None`: no card.
    pub fn view(r: &Record, feed: &Feed, channel: &str) -> Option<WhatsNewView> {
        let due = r.due.as_ref()?;
        let top = Version::parse(&due.version).ok()?;
        let from = due.from.as_deref().and_then(|f| Version::parse(f).ok());
        let first = Version::parse(&due.first).unwrap_or_else(|_| top.clone());
        let releases: Vec<String> = offered(feed, channel)
            .into_iter()
            .filter(|x| {
                let v = x.version();
                v <= top && from.as_ref().map_or(v >= first, |f| v > *f)
            })
            .map(|x| x.version.clone())
            .collect();
        releases.contains(&due.version).then(|| WhatsNewView { version: due.version.clone(), releases })
    }

    /// The record kept in `bytes`; `None` for one this release can't read.
    pub fn parse(bytes: &[u8]) -> Option<Record> {
        serde_json::from_slice::<Record>(bytes).ok().filter(|r| r.format == FORMAT)
    }

    /// What a kept file holds.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Kept {
        /// A record this release reads.
        Record(Record),
        /// A later release's record (this one ran after Go back): left as
        /// it is, and no card.
        Later,
        /// Neither (a damaged file): read as an empty record, replaced at
        /// the next change.
        Damaged,
    }

    /// What `bytes` hold.
    pub fn kept(bytes: &[u8]) -> Kept {
        if let Some(r) = parse(bytes) {
            return Kept::Record(r);
        }
        let format = serde_json::from_slice::<serde_json::Value>(bytes)
            .ok()
            .and_then(|v| v.get("format").and_then(serde_json::Value::as_u64));
        match format {
            Some(f) if f > u64::from(FORMAT) => Kept::Later,
            _ => Kept::Damaged,
        }
    }

    /// `r` as kept.
    pub fn bytes(r: &Record) -> Vec<u8> {
        let mut b = serde_json::to_vec(r).unwrap_or_default();
        b.push(b'\n');
        b
    }
}

#[cfg(test)]
mod tests {
    use super::whats_new::{self, Due, Event, Record};
    use super::*;
    use releases::feed::{ReleaseFile, TEST};
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

    fn sha(b: &[u8]) -> String {
        releases::hex(&Sha256::digest(b))
    }

    fn release(version: &str, channel: &str, notes: Option<Vec<u8>>) -> Release {
        let mut files = vec![ReleaseFile {
            name: format!("6529-Validator-{version}.dmg"),
            size: 10,
            sha256: sha(version.as_bytes()),
        }];
        if let Some(n) = notes {
            files.push(ReleaseFile { name: NOTES_FILE.into(), size: n.len() as u64, sha256: sha(&n) });
        }
        Release {
            version: version.into(),
            channel: channel.into(),
            severity: None,
            reason: None,
            date: "2026-11-08".into(),
            commit: "a".repeat(40),
            software_id: format!("0x{}", "b".repeat(64)),
            notes: format!("The summary of {version}."),
            notes_url: None,
            files,
        }
    }

    fn notes_of(v: &str) -> Vec<u8> {
        format!("# 6529 validator {v}\n\n## Fixed\n\n- One thing.\n").into_bytes()
    }

    fn feed(releases: Vec<Release>) -> Feed {
        Feed {
            format: 1,
            sequence: 7,
            published: "2026-11-08T00:00:00Z".into(),
            download_page: None,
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

    fn sample() -> Feed {
        let mut rs: Vec<Release> = ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11", "0.1.0-rc.10"]
            .iter()
            .map(|v| release(v, TEST, Some(notes_of(v))))
            .collect();
        rs.push(release("0.0.9", STABLE, None));
        feed(rs)
    }

    fn dir(name: &str) -> PathBuf {
        static N: AtomicU32 = AtomicU32::new(0);
        let d = std::env::temp_dir().join(format!(
            "validator-notes-{name}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn save() -> Box<Save> {
        Box::new(|dir: &Path, name: &str, bytes: &[u8]| node::store::write_durably(dir, name, bytes))
    }

    /// A fake 6529.io: answers by URL, counts requests.
    #[derive(Default)]
    struct Site {
        files: Mutex<HashMap<String, Result<Vec<u8>, FetchError>>>,
        asked: Mutex<Vec<String>>,
    }

    impl Site {
        fn serve(&self, version: &str, r: Result<Vec<u8>, FetchError>) {
            self.files.lock().unwrap().insert(format!("https://6529.io/validator/download/{version}/NOTES.md"), r);
        }
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    impl Fetcher for Site {
        fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
            self.asked.lock().unwrap().push(r.url.clone());
            let answer = self.files.lock().unwrap().get(&r.url).cloned().unwrap_or(Err(FetchError::Status(404)));
            answer.and_then(|b| {
                if b.len() as u64 > r.max_bytes {
                    Err(FetchError::TooLarge { limit: r.max_bytes })
                } else {
                    Ok(b)
                }
            })
        }
    }

    const URL: &str = "https://6529.io/validator/releases.json";

    fn yes() -> bool {
        true
    }

    #[test]
    fn a_round_keeps_each_offered_releases_checked_notes_newest_first() {
        let d = dir("round");
        let n = Notes::new(&d);
        let f = sample();
        let site = Site::default();
        for v in ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11", "0.1.0-rc.10"] {
            site.serve(v, Ok(notes_of(v)));
        }
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 4);
        assert_eq!(
            site.asked(),
            ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11", "0.1.0-rc.10"]
                .map(|v| format!("https://6529.io/validator/download/{v}/NOTES.md"))
        );
        let v = n.view(Some(&f), "0.1.0-rc.12", true, TEST, true);
        assert_eq!(
            v.releases.iter().map(|r| r.version.as_str()).collect::<Vec<_>>(),
            ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11", "0.1.0-rc.10", "0.0.9"]
        );
        assert_eq!(v.releases[0].full, NOTES_HELD);
        assert_eq!(v.releases[0].text.as_deref().map(str::as_bytes), Some(notes_of("0.1.0-rc.13").as_slice()));
        assert_eq!(v.releases[4].full, NOTES_NONE);
        assert_eq!(v.releases[4].summary, "The summary of 0.0.9.");
        // Held: the next round asks for nothing.
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 0);
        assert_eq!(site.asked().len(), 4);
        // A stable build is offered stable releases only.
        let s = n.view(Some(&f), "0.0.9", true, STABLE, true);
        assert_eq!(s.releases.len(), 1);
    }

    #[test]
    fn a_file_that_does_not_match_the_list_is_never_kept_and_waits_before_it_is_tried_again() {
        let d = dir("bad");
        let n = Notes::new(&d);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(notes_of("0.1.0-rc.13")))]);
        let site = Site::default();
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.99")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 0);
        assert!(!d.join(NOTES_DIR).join("0.1.0-rc.13.md").exists());
        let v = n.view(Some(&f), "0.1.0-rc.13", true, TEST, true);
        assert_eq!(v.releases[0].full, NOTES_FAILED);
        assert_eq!(v.releases[0].why.as_deref(), Some("their SHA-256 doesn't match 6529's release list"));
        assert_eq!(v.releases[0].text, None);
        // Not again within the hours that follow; then once more.
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000 + RETRY_AFTER_SECS - 1), 0);
        assert_eq!(site.asked().len(), 1);
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000 + RETRY_AFTER_SECS), 1);
        assert_eq!(n.view(Some(&f), "0.1.0-rc.13", true, TEST, true).releases[0].full, NOTES_HELD);
    }

    #[test]
    fn a_new_list_with_another_file_is_tried_at_once() {
        let d = dir("relist");
        let n = Notes::new(&d);
        let site = Site::default();
        let first = feed(vec![release("0.1.0-rc.13", TEST, Some(b"one".to_vec()))]);
        assert_eq!(n.round(&site, URL, &first, TEST, &*save(), &yes, 1000), 0);
        let second = feed(vec![release("0.1.0-rc.13", TEST, Some(b"two".to_vec()))]);
        site.serve("0.1.0-rc.13", Ok(b"two".to_vec()));
        assert_eq!(n.round(&site, URL, &second, TEST, &*save(), &yes, 1001), 1);
        // The file kept for the second list is not the first list's: under
        // the first, it would be fetched again.
        assert_eq!(n.view(Some(&first), "x", false, TEST, true).releases[0].full, NOTES_WAITING);
    }

    #[test]
    fn an_unreachable_host_ends_the_round_and_404s_do_not() {
        let d = dir("down");
        let n = Notes::new(&d);
        let f = sample();
        let site = Site::default();
        site.serve("0.1.0-rc.12", Err(FetchError::Transport("Tor client is not running".into())));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 0);
        // rc.13 answered 404, rc.12 couldn't be reached: rc.11 wasn't asked.
        assert_eq!(site.asked().len(), 2);
        let v = n.view(Some(&f), "0.1.0-rc.13", true, TEST, true);
        assert_eq!(v.releases[0].why.as_deref(), Some("6529.io doesn't offer them"));
        assert_eq!(
            v.releases[1].why.as_deref(),
            Some("Tor isn't connected yet, and this validator fetches nothing without it")
        );
        assert_eq!(v.releases[2].full, NOTES_WAITING);
        // With the check off, a file never fetched says so.
        assert_eq!(n.view(Some(&f), "0.1.0-rc.13", true, TEST, false).releases[2].full, NOTES_OFF);
        // The network's failure is tried again at the next round, at once;
        // the 404 waits.
        site.serve("0.1.0-rc.12", Ok(notes_of("0.1.0-rc.12")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1);
        let again: Vec<String> = site.asked().into_iter().skip(2).collect();
        assert!(again[0].contains("/0.1.0-rc.12/") && !again.iter().any(|u| u.contains("/0.1.0-rc.13/")), "{again:?}");
        assert_eq!(n.view(Some(&f), "0.1.0-rc.13", true, TEST, true).releases[1].full, NOTES_HELD);
    }

    #[test]
    fn an_older_releases_missing_notes_wait_for_a_newer_list() {
        let d = dir("older");
        let n = Notes::new(&d);
        let mut f = sample();
        let site = Site::default();
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 1);
        assert_eq!(site.asked().len(), 4, "rc.12, rc.11 and rc.10 aren't offered: 404");
        // Not again with the same list, however long it is held.
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000 + 10 * RETRY_AFTER_SECS), 0);
        assert_eq!(site.asked().len(), 4);
        // A newer list (the back-fill, say): each is asked for again.
        f.sequence += 1;
        site.serve("0.1.0-rc.12", Ok(notes_of("0.1.0-rc.12")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1);
        assert_eq!(site.asked().len(), 7);
    }

    #[test]
    fn a_busy_or_failing_server_is_asked_again_at_the_next_round() {
        let d = dir("busy");
        let n = Notes::new(&d);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(notes_of("0.1.0-rc.13")))]);
        for status in [429, 500, 503] {
            let site = Site::default();
            site.serve("0.1.0-rc.13", Err(FetchError::Status(status)));
            assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 0);
            assert_eq!(
                n.view(Some(&f), "x", false, TEST, true).releases[0].why,
                Some(format!("6529.io answered HTTP {status}"))
            );
            site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
            assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1, "HTTP {status}");
            let _ = std::fs::remove_dir_all(d.join(NOTES_DIR));
        }
    }

    #[test]
    fn each_release_says_whether_it_is_newer_than_the_one_running() {
        let n = Notes::new(&dir("newer"));
        let f = sample();
        let v = n.view(Some(&f), "0.1.0-rc.11", true, TEST, true);
        let newer: Vec<(&str, bool)> = v.releases.iter().map(|r| (r.version.as_str(), r.newer)).collect();
        assert_eq!(
            newer,
            [
                ("0.1.0-rc.13", true),
                ("0.1.0-rc.12", true),
                ("0.1.0-rc.11", false),
                ("0.1.0-rc.10", false),
                ("0.0.9", false)
            ]
        );
        // A build the list doesn't name, by the version compiled in.
        assert!(n.view(Some(&f), "0.1.0", false, TEST, true).releases.iter().all(|r| !r.newer));
        assert!(n.view(Some(&f), "not a version", false, TEST, true).releases.iter().all(|r| !r.newer));
    }

    #[test]
    fn nothing_is_fetched_while_the_check_is_off() {
        let d = dir("off");
        let n = Notes::new(&d);
        let f = sample();
        let site = Site::default();
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &|| false, 1000), 0);
        assert!(site.asked().is_empty());
        // Turned off during a round: the round stops at the next file.
        struct Switching<'a>(&'a Site, &'a AtomicBool);
        impl Fetcher for Switching<'_> {
            fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
                self.1.store(false, Ordering::SeqCst);
                self.0.fetch(r)
            }
        }
        let on = AtomicBool::new(true);
        for v in ["0.1.0-rc.13", "0.1.0-rc.12"] {
            site.serve(v, Ok(notes_of(v)));
        }
        assert_eq!(n.round(&Switching(&site, &on), URL, &f, TEST, &*save(), &|| on.load(Ordering::SeqCst), 1000), 1);
        assert_eq!(site.asked().len(), 1);
    }

    #[test]
    fn a_save_that_fails_names_no_folder_and_is_tried_again_at_the_next_round() {
        let d = dir("save");
        let n = Notes::new(&d);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(notes_of("0.1.0-rc.13")))]);
        let site = Site::default();
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
        let full: Box<Save> = Box::new(|_: &Path, _: &str, _: &[u8]| Err(std::io::Error::other("disk full")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*full, &yes, 1000), 0);
        let v = n.view(Some(&f), "x", false, TEST, true);
        assert_eq!(v.releases[0].why.as_deref(), Some("they couldn't be saved on this computer"));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1);
    }

    #[test]
    fn a_file_larger_than_the_list_says_is_cut_off_and_never_kept() {
        let d = dir("large");
        let n = Notes::new(&d);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(b"short".to_vec()))]);
        let site = Site::default();
        site.serve("0.1.0-rc.13", Ok(b"short, and then much longer".to_vec()));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 0);
        assert_eq!(
            n.view(Some(&f), "x", false, TEST, true).releases[0].why.as_deref(),
            Some("they were larger than 6529's release list says")
        );
        // A release that lists notes past the limit is not even asked for.
        let mut big = release("0.1.0-rc.14", TEST, None);
        big.files.push(ReleaseFile { name: NOTES_FILE.into(), size: MAX_NOTES_BYTES + 1, sha256: sha(b"") });
        let f = feed(vec![big]);
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 0);
        assert_eq!(site.asked().len(), 1);
        assert_eq!(n.view(Some(&f), "x", false, TEST, true).releases[0].full, NOTES_FAILED);
    }

    #[test]
    fn a_file_changed_on_disk_is_not_served_and_is_fetched_again() {
        let d = dir("disk");
        let n = Notes::new(&d);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(notes_of("0.1.0-rc.13")))]);
        let site = Site::default();
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 1);
        let path = d.join(NOTES_DIR).join("0.1.0-rc.13.md");
        std::fs::write(&path, b"# 6529 validator 0.1.0-rc.13\n\n<script>alert(1)</script>\n").unwrap();
        let v = n.view(Some(&f), "0.1.0-rc.13", true, TEST, true);
        assert_eq!((v.releases[0].full.as_str(), v.releases[0].text.as_deref()), (NOTES_WAITING, None));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1);
        assert_eq!(std::fs::read(&path).unwrap(), notes_of("0.1.0-rc.13"));
    }

    #[test]
    fn notes_of_releases_the_list_no_longer_names_are_removed() {
        let d = dir("prune");
        let n = Notes::new(&d);
        let site = Site::default();
        site.serve("0.1.0-rc.10", Ok(notes_of("0.1.0-rc.10")));
        site.serve("0.1.0-rc.13", Ok(notes_of("0.1.0-rc.13")));
        let f = feed(vec![release("0.1.0-rc.10", TEST, Some(notes_of("0.1.0-rc.10")))]);
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), 1);
        let f = feed(vec![release("0.1.0-rc.13", TEST, Some(notes_of("0.1.0-rc.13")))]);
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 1);
        assert!(!d.join(NOTES_DIR).join("0.1.0-rc.10.md").exists());
        assert!(d.join(NOTES_DIR).join("0.1.0-rc.13.md").exists());
    }

    #[test]
    fn at_most_a_rounds_worth_is_fetched_at_once() {
        let d = dir("cap");
        let n = Notes::new(&d);
        let rs: Vec<Release> =
            (1..=12).rev().map(|i| release(&format!("0.1.0-rc.{i}"), TEST, Some(b"n".to_vec()))).collect();
        let f = feed(rs);
        let site = Site::default();
        for i in 1..=12 {
            site.serve(&format!("0.1.0-rc.{i}"), Ok(b"n".to_vec()));
        }
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1000), PER_ROUND);
        assert!(site.asked()[0].ends_with("/0.1.0-rc.12/NOTES.md"));
        assert_eq!(n.round(&site, URL, &f, TEST, &*save(), &yes, 1001), 12 - PER_ROUND);
    }

    // ------------------------------------------------------- What's new --

    fn rec(ran: Option<&str>, due: Option<(&str, Option<&str>)>) -> Record {
        Record {
            format: whats_new::FORMAT,
            ran: ran.map(str::to_string),
            due: due.map(|(v, f)| Due { version: v.into(), from: f.map(str::to_string), first: v.into() }),
            seen: None,
        }
    }

    fn seen(mut r: Record, v: &str) -> Record {
        r.seen = Some(v.into());
        r
    }

    /// Every case of [`whats_new::step`], as a table.
    #[test]
    fn whats_new_shows_once_after_an_update_and_never_otherwise() {
        let run = |version, ran_before| Event::Running { version, ran_before };
        let cases: Vec<(&str, Record, Event<'_>, Record)> = vec![
            ("fresh install", rec(None, None), run("0.1.0-rc.13", false), rec(Some("0.1.0-rc.13"), None)),
            (
                "the update to rc.13 itself: no record, a list held",
                rec(None, None),
                run("0.1.0-rc.13", true),
                rec(Some("0.1.0-rc.13"), Some(("0.1.0-rc.13", None))),
            ),
            (
                "an update",
                rec(Some("0.1.0-rc.13"), None),
                run("0.1.0-rc.14", false),
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
            ),
            (
                "a second update before the card was closed keeps where it started",
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
                run("0.1.0-rc.15", false),
                Record {
                    due: Some(Due {
                        version: "0.1.0-rc.15".into(),
                        from: Some("0.1.0-rc.13".into()),
                        first: "0.1.0-rc.14".into(),
                    }),
                    ..rec(Some("0.1.0-rc.15"), None)
                },
            ),
            (
                "a second update over the first card of rc.13 keeps rc.13 in it",
                rec(Some("0.1.0-rc.13"), Some(("0.1.0-rc.13", None))),
                run("0.1.0-rc.14", true),
                Record {
                    due: Some(Due { version: "0.1.0-rc.14".into(), from: None, first: "0.1.0-rc.13".into() }),
                    ..rec(Some("0.1.0-rc.14"), None)
                },
            ),
            (
                "forward again after Go back: the card closed before stays closed",
                seen(rec(Some("0.1.0-rc.13"), None), "0.1.0-rc.14"),
                run("0.1.0-rc.14", true),
                seen(rec(Some("0.1.0-rc.14"), None), "0.1.0-rc.14"),
            ),
            (
                "an update past the card closed before shows",
                seen(rec(Some("0.1.0-rc.14"), None), "0.1.0-rc.14"),
                run("0.1.0-rc.15", true),
                seen(rec(Some("0.1.0-rc.15"), Some(("0.1.0-rc.15", Some("0.1.0-rc.14")))), "0.1.0-rc.14"),
            ),
            (
                "the same release again",
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
                run("0.1.0-rc.14", true),
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
            ),
            (
                "Go back",
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
                run("0.1.0-rc.13", true),
                rec(Some("0.1.0-rc.13"), None),
            ),
            (
                "a version that can't be compared",
                rec(Some("not a version"), None),
                run("0.1.0-rc.13", true),
                rec(Some("0.1.0-rc.13"), None),
            ),
            (
                "closed",
                rec(Some("0.1.0-rc.14"), Some(("0.1.0-rc.14", Some("0.1.0-rc.13")))),
                Event::Seen { version: "0.1.0-rc.14" },
                seen(rec(Some("0.1.0-rc.14"), None), "0.1.0-rc.14"),
            ),
            (
                "a card no longer due, closed in another window",
                rec(Some("0.1.0-rc.15"), Some(("0.1.0-rc.15", Some("0.1.0-rc.13")))),
                Event::Seen { version: "0.1.0-rc.14" },
                rec(Some("0.1.0-rc.15"), Some(("0.1.0-rc.15", Some("0.1.0-rc.13")))),
            ),
            (
                "closed with nothing due",
                rec(Some("0.1.0-rc.13"), None),
                Event::Seen { version: "0.1.0-rc.13" },
                rec(Some("0.1.0-rc.13"), None),
            ),
        ];
        for (name, before, e, after) in cases {
            assert_eq!(whats_new::step(&before, e), after, "{name}");
        }
    }

    #[test]
    fn whats_new_covers_the_releases_since_the_one_before_newest_first() {
        let f = sample();
        let since = rec(Some("0.1.0-rc.13"), Some(("0.1.0-rc.13", Some("0.1.0-rc.10"))));
        let v = whats_new::view(&since, &f, TEST).unwrap();
        assert_eq!(v.version, "0.1.0-rc.13");
        assert_eq!(v.releases, ["0.1.0-rc.13", "0.1.0-rc.12", "0.1.0-rc.11"]);
        let alone = rec(Some("0.1.0-rc.13"), Some(("0.1.0-rc.13", None)));
        assert_eq!(whats_new::view(&alone, &f, TEST).unwrap().releases, ["0.1.0-rc.13"]);
        // Over a card never closed: from its first release on.
        let over = whats_new::step(&alone, Event::Running { version: "0.1.0-rc.14", ran_before: true });
        let mut f14 = sample();
        f14.releases.insert(0, release("0.1.0-rc.14", TEST, None));
        assert_eq!(whats_new::view(&over, &f14, TEST).unwrap().releases, ["0.1.0-rc.14", "0.1.0-rc.13"]);
        assert_eq!(whats_new::view(&rec(Some("0.1.0-rc.13"), None), &f, TEST), None);
        // A card for a release the list doesn't offer shows nothing.
        let other = rec(Some("0.2.0"), Some(("0.2.0", Some("0.1.0-rc.13"))));
        assert_eq!(whats_new::view(&other, &f, TEST), None);
    }

    #[test]
    fn a_later_record_is_left_alone_and_a_damaged_one_reads_as_empty() {
        assert_eq!(whats_new::kept(br#"{"format":2,"ran":"0.2.0"}"#), whats_new::Kept::Later);
        assert_eq!(whats_new::kept(b"{not json"), whats_new::Kept::Damaged);
        assert_eq!(whats_new::kept(br#"{"format":0}"#), whats_new::Kept::Damaged);
        let r = rec(Some("0.1.0-rc.13"), None);
        assert_eq!(whats_new::kept(&whats_new::bytes(&r)), whats_new::Kept::Record(r));
        // A closed card that can't be read closes nothing.
        let odd = seen(rec(Some("0.1.0-rc.13"), None), "not a version");
        let after = whats_new::step(&odd, Event::Running { version: "0.1.0-rc.14", ran_before: false });
        assert_eq!(after.due.map(|d| d.version), Some("0.1.0-rc.14".to_string()));
    }

    #[test]
    fn the_record_reads_back_and_another_format_is_not_read() {
        let r = seen(rec(Some("0.1.0-rc.13"), Some(("0.1.0-rc.13", None))), "0.1.0-rc.12");
        assert_eq!(whats_new::parse(&whats_new::bytes(&r)), Some(r));
        assert_eq!(whats_new::parse(br#"{"format":2,"ran":null,"due":null}"#), None);
        assert_eq!(whats_new::parse(b"not json"), None);
    }
}
