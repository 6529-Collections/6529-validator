//! Automatic updates, the node's side (`docs/releases-feed.md` section 10):
//! when the node downloads a newer release by itself, and what it tells the
//! page. The node installs nothing; the updater (`crate::updater`) does.
//!
//! - **A random wait.** A newer release held from the signed list is
//!   downloaded within [`WAIT_MAX`] of the node first holding it, urgent or
//!   not, so the network doesn't restart in the same minute; none starts
//!   around the day's vote ([`HOLD`]). The time is kept in [`FILE`], so a
//!   restart of the node doesn't draw it again. A download that fails is
//!   tried again an hour or two later.
//! - **The way back on Windows.** Going back there means installing the
//!   release before with its own Setup.exe. 6529.io serves only the newest
//!   release's files, so the node downloads this release's Setup.exe while
//!   it is the newest, once, at a random time within [`WAY_BACK_MAX`]
//!   (`run/update/way-back/`, [`node_api::install::WAY_BACK_FILE`]).
//! - **What the page shows** ([`view`]): the setting, where the next
//!   release is (waiting, downloading, ready, installing), and the updater's
//!   last line, from its folder ([`node_api::install::updater_dir`]).

use node_api::install::{UpdaterResult, UpdaterStatus};
use node_api::sm::auto::Shown;
use node_api::status::{
    AutoResultView, AutoView, DownloadView, FetchState, AUTO_BLOCKED, AUTO_DOWNLOADING, AUTO_FAILED, AUTO_IDLE,
    AUTO_INSTALLING, AUTO_OFF, AUTO_READY, AUTO_ROLLED_BACK, AUTO_UPDATED, AUTO_WAITING,
};
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The node's record in `<data>/update/`.
pub const FILE: &str = "auto.json";

/// [`Kept::format`].
pub const FORMAT: u32 = 1;

/// The longest random wait before a newer release downloads, urgent or
/// not, but for the hold around the day's vote ([`start_at`]). On
/// validators running rc.24 or older, a release not marked urgent waits 30
/// minutes to 12 hours.
pub const WAIT_MAX: u64 = 30 * 60;

/// A failed download is tried again after this, plus up to as long again.
pub const RETRY: u64 = 60 * 60;

/// The way back is downloaded within this long of it being due.
pub const WAY_BACK_MAX: u64 = 6 * 60 * 60;

/// How long the updater's last line stays on Today unless closed.
pub const LAST_SHOWN: u64 = 3 * 86_400;

/// The updater's status counts as current for this long: it runs every 15
/// minutes.
pub const UPDATER_FRESH: u64 = 60 * 60;

/// A newer release the node downloads by itself, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Due {
    /// The release.
    pub version: String,
    /// Its file's SHA-256, as the list gives it.
    pub sha256: String,
    /// When the node first held it (Unix seconds, wall clock).
    pub first_seen_unix: u64,
    /// When the download starts.
    pub download_at_unix: u64,
    /// Downloads of it that failed.
    #[serde(default)]
    pub failures: u32,
    /// When the node last started its download (Unix seconds).
    #[serde(default)]
    pub attempted_unix: Option<u64>,
    /// Why the last automatic download of it didn't work, in the
    /// download's plain words, until the next one starts: the page says it
    /// while the next try waits ([`AutoView::last_error`]). `None`: none
    /// failed, or the holder cancelled it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// [`FILE`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// [`FORMAT`].
    pub format: u32,
    /// The release the node downloads by itself, if any.
    #[serde(default)]
    pub due: Option<Due>,
    /// The way back (Windows): the running release's own file, when it
    /// downloads.
    #[serde(default)]
    pub way_back: Option<Due>,
    /// The updater's last line the holder closed: its `at_unix`.
    #[serde(default)]
    pub seen_result_at: Option<u64>,
}

impl Kept {
    /// The record kept, or an empty one for one that can't be read.
    pub fn read(dir: &Path) -> Kept {
        std::fs::read(dir.join(FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Kept>(&b).ok())
            .filter(|k| k.format == FORMAT)
            .unwrap_or(Kept { format: FORMAT, ..Kept::default() })
    }

    /// Its bytes.
    pub fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).unwrap_or_default()
    }
}

/// The wait for a release first held now, from a random `pick`: the same
/// whatever the release's severity. Severity sets the alerts, and an urgent
/// release cuts through the updater's probation; the node's wait doesn't
/// read it.
pub fn wait(pick: u64) -> u64 {
    pick % WAIT_MAX
}

/// The download of `version`'s file `sha256`: kept as it was when it is the
/// same one, else drawn now.
pub fn due(kept: Option<&Due>, version: &str, sha256: &str, now: u64, pick: u64) -> Due {
    match kept {
        Some(d) if d.version == version && d.sha256 == sha256 => d.clone(),
        _ => Due {
            version: version.into(),
            sha256: sha256.into(),
            first_seen_unix: now,
            download_at_unix: now + wait(pick),
            failures: 0,
            attempted_unix: None,
            last_error: None,
        },
    }
}

/// `d` while Update now's download of its file runs or is done (`state`):
/// once its own time has come, counted as started then. So that download
/// cancelled or removed waits for [`retry`], an hour or two, rather than
/// start again by itself at once.
pub fn by_hand(d: Due, state: Option<FetchState>, now: u64) -> Due {
    match state {
        Some(FetchState::Downloading | FetchState::Ready)
            if d.attempted_unix.is_none() && now >= d.download_at_unix =>
        {
            Due { attempted_unix: Some(now), ..d }
        }
        _ => d,
    }
}

/// After a failed download: again in [`RETRY`] to twice that, with why it
/// failed (`why`: the download's own words; `None` when it was cancelled,
/// or the node restarted with nothing of it on disk).
pub fn retry(d: &Due, now: u64, pick: u64, why: Option<String>) -> Due {
    Due {
        download_at_unix: now + RETRY + pick % RETRY,
        failures: d.failures + 1,
        attempted_unix: None,
        last_error: why,
        ..d.clone()
    }
}

/// The hold around the day's vote: as long as the node's restart gap can
/// hold an install for it ([`node_api::install::restart_gap`]), from
/// [`node_api::install::RESTART_SOON_SECS`] before the next day starts
/// until [`node_api::install::VOTE_DAY_SECS`] into it.
pub const HOLD: u64 = node_api::install::RESTART_SOON_SECS + node_api::install::VOTE_DAY_SECS;

/// While the day's vote is near or under way at `now_p` (protocol time),
/// in the restart gap's window, an automatic download doesn't start, so
/// its traffic stays off the vote's way: `Some` with the time the window
/// ends. Update now isn't held.
pub fn held_until(now_p: u64) -> Option<u64> {
    let day = now_p / 86_400 * 86_400;
    if day + 86_400 - now_p <= node_api::install::RESTART_SOON_SECS {
        return Some(day + 86_400 + node_api::install::VOTE_DAY_SECS);
    }
    (now_p < day + node_api::install::VOTE_DAY_SECS).then_some(day + node_api::install::VOTE_DAY_SECS)
}

/// [`held_until`], unless `overdue`: past this release's deadline for a
/// version below the list's `min_supported`, or while the chain stopped as
/// it is too old to follow, the update comes first, so it downloads at
/// once, never after the vote (0.31.1).
pub fn hold_end(now_p: u64, overdue: bool) -> Option<u64> {
    if overdue {
        None
    } else {
        held_until(now_p)
    }
}

/// [`start_at`], with no hold when `overdue` ([`hold_end`]).
pub fn start_at_for(due_p: u64, now_p: u64, overdue: bool) -> u64 {
    if overdue {
        due_p.max(now_p)
    } else {
        start_at(due_p, now_p)
    }
}

/// When an automatic download due at `due_p` starts, seen at `now_p` (both
/// protocol time). A due time inside the hold ([`held_until`]) moves into
/// the [`WAIT_MAX`] after it, in the same order: the whole hold ([`HOLD`])
/// is squeezed into those 30 minutes. So the downloads held keep a spread
/// rather than all start as it ends, and none starts more than
/// [`WAIT_MAX`] after it. One due before the hold and still waiting in it
/// (the validator was off) starts as the hold ends.
pub fn start_at(due_p: u64, now_p: u64) -> u64 {
    let due = held_until(due_p).map_or(due_p, |end| end + (due_p + HOLD - end) * WAIT_MAX / HOLD);
    let t = due.max(now_p);
    held_until(t).unwrap_or(t)
}

/// [`step`], with the hold around the vote: a download that would start
/// waits until [`start_at`]. `now` is the wall clock, `now_p` protocol time.
pub fn step_held(d: &Due, state: Option<FetchState>, part: bool, now: u64, now_p: u64) -> Step {
    match step(d, state, part, now) {
        Step::Start if now_p < start_at((now_p + d.download_at_unix).saturating_sub(now), now_p) => Step::Wait,
        s => s,
    }
}

/// [`step_held`], with no hold when `overdue` ([`hold_end`]).
pub fn step_held_for(d: &Due, state: Option<FetchState>, part: bool, now: u64, now_p: u64, overdue: bool) -> Step {
    if overdue {
        step(d, state, part, now)
    } else {
        step_held(d, state, part, now, now_p)
    }
}

/// What to do about a release's download now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Nothing: it waits, runs, or is ready.
    Wait,
    /// Start it.
    Start,
    /// It was started for this time and isn't running or ready any more
    /// (it failed, the holder cancelled it, or the node restarted with
    /// nothing of it on disk): try again later ([`retry`]).
    Retry,
}

/// What to do about `d` at `now`, with Update now's download of that file in
/// `state` (`None`: none), and `part` when a part of the file is on disk
/// from before a restart of the node: that one resumes at once.
pub fn step(d: &Due, state: Option<FetchState>, part: bool, now: u64) -> Step {
    match state {
        Some(FetchState::Ready | FetchState::Downloading) => Step::Wait,
        _ if now < d.download_at_unix => Step::Wait,
        None if part => Step::Start,
        _ if d.attempted_unix.is_some_and(|a| a >= d.download_at_unix) => Step::Retry,
        _ => Step::Start,
    }
}

/// What the node knows of the updater, from its folder.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Updater {
    /// Its status file.
    pub status: Option<UpdaterStatus>,
    /// Its result file.
    pub result: Option<UpdaterResult>,
}

impl Updater {
    /// The two files in `dir`, each checked when read; a file that can't be
    /// used counts as missing.
    pub fn read(dir: &Path) -> Updater {
        let small = |name: &str| {
            use std::io::Read;
            let mut b = Vec::new();
            std::fs::File::open(dir.join(name)).ok()?.take(16 * 1024).read_to_end(&mut b).ok()?;
            Some(b)
        };
        Updater {
            status: small(node_api::install::UPDATER_STATUS_FILE).and_then(|b| UpdaterStatus::parse(&b).ok()),
            result: small(node_api::install::UPDATER_RESULT_FILE).and_then(|b| UpdaterResult::parse(&b).ok()),
        }
    }
}

/// What the node holds of the newest release for [`view`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer<'a> {
    /// The release.
    pub version: &'a str,
    /// Its file's SHA-256.
    pub sha256: &'a str,
}

/// How long the validator has run since it last saw the updater run, by
/// its own monotonic clock ([`Quiet::look`]). The updater's status file
/// gives the time of its run by the wall clock, which jumps when a laptop
/// sleeps: an hour asleep is no hour without the updater, and the updater
/// runs again soon after the computer wakes.
#[derive(Clone, Debug, Default)]
pub struct Quiet {
    /// The updater's last run as the validator saw it (`ran_unix`).
    ran: Option<u64>,
    /// The validator's last look.
    last: Option<std::time::Instant>,
    /// Time awake since `ran` changed, in milliseconds.
    awake_ms: u64,
}

/// A gap between two looks longer than this is a computer that slept, or a
/// validator that didn't look: it doesn't count. The validator looks every
/// second while automatic updates are on.
pub const AWAKE_STEP: u64 = 5 * 60;

impl Quiet {
    /// One look at `now`, with the updater's last run `ran`: the seconds
    /// the validator has run since that run changed.
    pub fn look(&mut self, ran: Option<u64>, now: std::time::Instant) -> u64 {
        if let Some(last) = self.last {
            let gap = u64::try_from(now.saturating_duration_since(last).as_millis()).unwrap_or(u64::MAX);
            if gap <= AWAKE_STEP * 1000 {
                self.awake_ms = self.awake_ms.saturating_add(gap);
            }
        }
        self.last = Some(now);
        if ran != self.ran {
            self.ran = ran;
            self.awake_ms = 0;
        }
        self.awake_ms / 1000
    }
}

/// The validator's run that serves the page: the release it is, and when
/// it started (Unix seconds, wall clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThisRun<'a> {
    /// The release that runs.
    pub release: &'a str,
    /// When this run started.
    pub started_unix: u64,
}

/// Whether the updater's last line is a failure of the release that runs
/// now, from before this run started, while this run has passed the
/// updater's own test of a healthy release: answering for
/// [`node_api::sm::auto::HEALTHY_SECS`] (`now_w`, the wall clock). Such a
/// run shows the release starts and answers, so the line's claim that it
/// didn't run properly no longer holds; a release that crashes or hangs
/// within 2 minutes of each start keeps its line. A failure found while
/// this run went on stays, and so does a line that the release's first
/// day's vote went wrong ([`node_api::sm::auto::no_back_vote_line`]): a
/// restart doesn't change the vote. Two cases go with such a restart,
/// since the result alone can't tell them apart: a vote fault the updater
/// worded as not running properly (it couldn't go back), and a release
/// that answered past 2 minutes and later stopped answering (the
/// probation's silence). Telling them apart needs a field in the
/// updater's result, the updater machine's change planned for the next
/// train. The result of a Go back the holder asked ([`UpdaterResult::asked`])
/// is never about the release's health, and stays: a way back that failed
/// may start the service again before it says so.
pub fn outdated_failure(r: &UpdaterResult, run: Option<ThisRun<'_>>, now_w: u64) -> bool {
    use node_api::sm::auto::{no_back_vote_line, Fault, Outcome, HEALTHY_SECS};
    let Some(t) =
        run.filter(|t| r.outcome == Outcome::Failed && !r.asked && r.to == t.release && t.started_unix > r.at_unix)
    else {
        return false;
    };
    let healthy = now_w >= t.started_unix.saturating_add(HEALTHY_SECS);
    let vote = || {
        [Fault::OtherRoot, Fault::NotSigned, Fault::NotComputed]
            .into_iter()
            .any(|f| r.line == no_back_vote_line(&r.from, &r.to, f))
    };
    healthy && !vote()
}

/// The status's [`AutoView`]. `on`: `[update] auto`; `check`: `[update]
/// check`; `offer`: this install's file of a newer release, when one is
/// held; `download`: Update now's download, when it is that file's;
/// `quiet`: how long the validator has run without seeing the updater run
/// ([`Quiet`]); `unset`: why the updater doesn't run on this computer,
/// when the validator can tell ([`updater_unset`]: [`NOT_SET_UP`] on
/// Windows; on a Mac [`MAC_NOT_SET_UP`], or [`MAC_NO_UPDATER`] in every
/// state once it hasn't run for an hour); `now_w` and `now_p`: the
/// wall clock and protocol time; `run`: the run that serves the page
/// ([`outdated_failure`]).
#[allow(clippy::too_many_arguments)]
pub fn view(
    on: bool,
    check: bool,
    kept: &Kept,
    offer: Option<Offer<'_>>,
    download: Option<&DownloadView>,
    updater: &Updater,
    quiet: u64,
    unset: Option<&str>,
    now_w: u64,
    now_p: u64,
    run: Option<ThisRun<'_>>,
) -> AutoView {
    let last = updater
        .result
        .as_ref()
        .filter(|r| kept.seen_result_at.is_none_or(|s| r.at_unix > s) && now_w.saturating_sub(r.at_unix) < LAST_SHOWN)
        .filter(|r| !outdated_failure(r, run, now_w))
        .map(|r| AutoResultView {
            outcome: match r.outcome {
                node_api::sm::auto::Outcome::Updated => AUTO_UPDATED,
                node_api::sm::auto::Outcome::RolledBack => AUTO_ROLLED_BACK,
                node_api::sm::auto::Outcome::Failed => AUTO_FAILED,
            }
            .into(),
            from: r.from.clone(),
            to: r.to.clone(),
            at_unix: r.at_unix,
            line: r.line.clone(),
            asked: r.asked,
        });
    let fresh = updater.status.as_ref().filter(|s| now_w.saturating_sub(s.ran_unix) < UPDATER_FRESH);
    // The release the updater won't install, and why, for as long as it
    // won't: Update keeps saying it after Today's line is closed.
    let refused_view =
        updater.status.as_ref().and_then(|s| s.refused.as_ref()).map(|r| node_api::status::AutoRefusedView {
            version: r.version.clone(),
            why: match r.why {
                node_api::sm::auto::Why::RolledBack => AUTO_ROLLED_BACK,
                node_api::sm::auto::Why::ByHand => node_api::status::AUTO_BY_HAND,
                node_api::sm::auto::Why::Reinstalled => node_api::status::AUTO_REINSTALLED,
                node_api::sm::auto::Why::Failed => AUTO_FAILED,
            }
            .into(),
        });
    let mut v = AutoView {
        refused: refused_view,
        on,
        state: AUTO_IDLE.into(),
        last,
        updater_ran_unix: updater.status.as_ref().map(|s| s.ran_unix),
        ..AutoView::default()
    };
    if !on || !check {
        v.state = AUTO_OFF.into();
        // Turned off while Windows finishes an install, or a way back, at
        // its restart: Windows finishes it all the same, and the page says
        // so.
        let restart = fresh.filter(|s| s.shown == Shown::Installing).and_then(|s| s.waiting_for.as_deref());
        if restart.is_some_and(|w| {
            node_api::sm::auto::restart_for(w).is_some() || w.starts_with(node_api::sm::auto::BACK_RESTART_WAIT)
        }) {
            v.waiting_for = restart.map(Into::into);
        }
        // What blocks the updater, which it says even while off: turned
        // on, Settings says it at once.
        v.blocked = fresh.filter(|s| s.shown == Shown::Blocked).and_then(|s| s.blocked.clone());
        return v;
    }
    if let Some(s) = fresh.filter(|s| s.shown == Shown::Blocked) {
        v.state = AUTO_BLOCKED.into();
        v.blocked = s.blocked.clone();
        return v;
    }
    // No updater on this computer, and none ran within the hour: blocked,
    // with why, never "Restart this computer". On a Mac also an updater set
    // up that hasn't run for an hour, whatever the release's state: the app
    // starts it again.
    if let Some(why) = unset.filter(|_| fresh.is_none()) {
        v.state = AUTO_BLOCKED.into();
        v.blocked = Some(why.into());
        return v;
    }
    if fresh.is_some_and(|s| s.shown == Shown::Installing) {
        v.state = AUTO_INSTALLING.into();
        v.waiting_for = fresh.and_then(|s| s.waiting_for.clone());
        return v;
    }
    // On probation after an automatic install: the release checked
    // through its first day's vote, and about when.
    v.vote_check = fresh.filter(|s| s.shown == Shown::Idle).and_then(|s| s.checking.clone());
    let Some(o) = offer.filter(|o| !refused(updater, o)) else { return v };
    // What the updater skipped, which the node can't see for itself (a
    // release no list names, one below the chain's floor, a config.toml it
    // can't read): with a release to install, nothing installs it by itself.
    // A line about another release than the one on offer now (a newer list
    // came since that run) says nothing of this one.
    let skip = fresh.filter(|s| s.skipped_for.as_deref().is_none_or(|v| v == o.version));
    if let Some(line) = skip.and_then(|s| s.skipped.as_deref()) {
        v.state = AUTO_BLOCKED.into();
        v.blocked = Some(line.into());
        return v;
    }
    let mine = download.filter(|d| d.version == o.version && d.sha256 == o.sha256);
    match mine.map(|d| d.state) {
        Some(FetchState::Ready) => {
            v.state = AUTO_READY.into();
            // The node's own answer fills in the duty it waits for (api.rs);
            // an updater that doesn't run is said here, once the validator
            // itself has run for an hour without seeing it run. A probation
            // holds it until the release that runs is checked.
            if fresh.is_none() && quiet >= UPDATER_FRESH {
                v.waiting_for = Some(NO_UPDATER.into());
            } else if let Some(c) = &v.vote_check {
                v.waiting_for = Some(node_api::sm::auto::install_wait_line(&c.version, c.at_unix));
            }
        }
        Some(FetchState::Downloading) => v.state = AUTO_DOWNLOADING.into(),
        _ => {
            v.state = AUTO_WAITING.into();
            let d = kept.due.as_ref().filter(|d| d.version == o.version && d.sha256 == o.sha256);
            // When it starts: the hold before the vote counted.
            v.download_at = d.map(|d| start_at((now_p + d.download_at_unix).saturating_sub(now_w), now_p));
            // Why the last one didn't work, while the next try waits.
            v.last_error = d.and_then(|d| d.last_error.clone());
        }
    }
    v
}

/// [`view`], its download time with no hold when `overdue` ([`hold_end`]).
#[allow(clippy::too_many_arguments)]
pub fn view_held(
    on: bool,
    check: bool,
    kept: &Kept,
    offer: Option<Offer<'_>>,
    download: Option<&DownloadView>,
    updater: &Updater,
    quiet: u64,
    unset: Option<&str>,
    now_w: u64,
    now_p: u64,
    run: Option<ThisRun<'_>>,
    overdue: bool,
) -> AutoView {
    let mine = offer.clone();
    let mut v = view(on, check, kept, offer, download, updater, quiet, unset, now_w, now_p, run);
    if overdue && v.state == AUTO_WAITING {
        let same = |d: &&Due| mine.as_ref().is_some_and(|o| d.version == o.version && d.sha256 == o.sha256);
        let d = kept.due.as_ref().filter(same);
        v.download_at = d.map(|d| start_at_for((now_p + d.download_at_unix).saturating_sub(now_w), now_p, true));
    }
    v
}

/// Whether the updater refuses `o` (it failed or went back here, the
/// holder went back from it, or installed again by hand): the node doesn't
/// download it by itself, and the page says nothing waits. The updater's
/// own rule: a refusal that names no file refuses every file of that
/// release.
pub fn refused(updater: &Updater, o: &Offer<'_>) -> bool {
    updater
        .status
        .as_ref()
        .and_then(|s| s.refused.as_ref())
        .is_some_and(|r| node_api::sm::auto::refuses(r, o.version, o.sha256))
}

/// What a ready release waits for while the updater hasn't run for an hour.
pub use node_api::install::NO_UPDATER;

/// The updater's sentence as of now: a restart it waits for that has
/// happened, and that its next run (5 minutes after boot) hasn't written
/// over yet, is said as what comes next. Windows' restart to finish the
/// install of the release that now runs, nothing newer listed: no
/// sentence, so the page says this validator checks it. Its restart to go
/// back to the release that now runs: the updater's check of it, as its
/// next run says it (`service_sm::auto::going_back_line`), from the
/// release it went back from.
#[cfg_attr(not(test), allow(dead_code))]
pub fn as_of_now(w: Option<&str>, current: &str, newer: bool, left: Option<&str>) -> Option<String> {
    as_of_now_since(w, current, newer, left, false)
}

/// What [`as_of_now`] says when the computer has started since the
/// updater's last run (`restarted`) and the release that ran before still
/// runs: the restart happened, and the updater, 5 minutes after boot,
/// says what comes of it. Not a step: nothing asks for another restart.
pub fn restarted_line(current: &str) -> String {
    format!("Windows has restarted, and {current} still runs. The updater looks at it within 5 minutes.")
}

/// [`as_of_now`], knowing whether the computer has started since the
/// updater's last run ([`restarted_line`]).
pub fn as_of_now_since(
    w: Option<&str>,
    current: &str,
    _newer: bool,
    left: Option<&str>,
    restarted: bool,
) -> Option<String> {
    let w = w?;
    // Done once the release it names runs: the updater checks it next.
    if node_api::sm::auto::restart_for(w) == Some(current) {
        return Some(node_api::sm::auto::watching_line(current));
    }
    // Restarted since, and the release it was to replace still runs: the
    // restart happened; the updater's next run says what came of it.
    let back_to = w.strip_prefix(node_api::sm::auto::BACK_RESTART_WAIT).map(|f| f.trim_end_matches('.'));
    if restarted && (node_api::sm::auto::restart_for(w).is_some() || back_to.is_some_and(|f| f != current)) {
        return Some(restarted_line(current));
    }
    // A release installed by hand during a way back's wait, neither of its
    // two: nothing from the wait.
    if let Some(from) = w.strip_prefix(node_api::sm::auto::BACK_RESTART_WAIT).map(|f| f.trim_end_matches('.')) {
        if from != current && left != Some(current) {
            return None;
        }
    }
    if w == node_api::sm::auto::back_restart_wait(current) {
        return Some(match left {
            Some(to) => node_api::sm::auto::going_back_line(current, to),
            None => format!("This validator checks that {current} runs properly. The check takes up to 10 minutes."),
        });
    }
    Some(w.to_string())
}

/// Why automatic updates don't run on a Windows computer whose updater
/// isn't set up: the installer sets it up only from a folder no other
/// account can change, its own folder in Program Files (the updater's
/// `installed_folder_refusal`), and `validator service install` run by
/// hand leaves it as it is.
pub const NOT_SET_UP: &str = "The automatic updater isn't set up on this computer. The installer sets it up when 6529 \
                              Validator is in its own folder in Program Files. Install it there again from \
                              6529.io/validator, or use Update now.";

/// Why automatic updates don't run on a Windows computer whose updater is
/// set up but stops at its folders' checks, before it writes anything the
/// validator reads: the command that removes it, then the installer, which
/// sets it up again. The page would otherwise say, after an hour, to
/// restart the computer. Only Windows' check reads it.
#[cfg_attr(not(windows), allow(dead_code))]
pub const UPDATER_FOLDERS: &str = "The automatic updater can't run from its folder on this computer. In PowerShell \
                                   opened as administrator, run validator service remove-updater, then run the 6529 \
                                   Validator installer again.";

/// [`UPDATER_FOLDERS`]'s case when the folder that fails is the installed
/// program's: the updater's own step for it
/// (`updater::windows::installed_folder_refusal`).
#[cfg_attr(not(windows), allow(dead_code))]
pub const INSTALLED_FOLDER: &str = "The automatic updater doesn't take its program from where 6529 Validator is \
                                    installed: other accounts may change that folder. To have updates install by \
                                    themselves, uninstall 6529 Validator and install it again in its own folder in \
                                    Program Files.";

/// The Mac's two lines when its updater doesn't run, which send the holder
/// to the app: the updater's LaunchAgent not set up (the app writes it each
/// time it opens, crates/app `sys::prepare_updater`), or set up and silent
/// for an hour. node-api keeps them, as it keeps [`NO_UPDATER`], so the
/// holder's step reads them there. And the system daemon's, which updates
/// by hand.
pub use node_api::install::{MAC_DAEMON, MAC_NOT_SET_UP, MAC_NO_UPDATER};

/// The updater's LaunchAgent on a Mac, in `~/Library/LaunchAgents`, as the
/// app writes it (crates/app `update::updater_plist`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MAC_UPDATER_PLIST: &str = "io.6529.validator.updater.plist";

/// How long a Mac's validator runs before it says the updater isn't set
/// up: the app writes the updater's agent a few seconds after it starts
/// the validator's own.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const MAC_SETUP_GRACE: u64 = 2 * 60;

/// The program a LaunchAgent's property list runs: the first `<string>` of
/// its `ProgramArguments` array, in the XML form the app writes, with
/// XML's five named characters and numbered ones read back. `None` for
/// anything else (a binary property list, no such key): the app writes the
/// file again when it opens.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn plist_program(plist: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(plist).ok()?;
    let after = text.split_once("<key>ProgramArguments</key>")?.1.trim_start();
    let first = after.strip_prefix("<array>")?.trim_start().strip_prefix("<string>")?;
    let (raw, _) = first.split_once("</string>")?;
    if raw.is_empty() || raw.contains('<') {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(i) = rest.find('&') {
        out.push_str(&rest[..i]);
        let (name, tail) = rest[i + 1..].split_once(';')?;
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            n => {
                let code = match n.strip_prefix("#x").or_else(|| n.strip_prefix("#X")) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => n.strip_prefix('#')?.parse().ok()?,
                };
                char::from_u32(code)?
            }
        };
        out.push(c);
        rest = tail;
    }
    out.push_str(rest);
    Some(out)
}

/// The Mac updater's LaunchAgent as this validator read it.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacPlist<'a> {
    /// No such file.
    Missing,
    /// Its bytes.
    Read(&'a [u8]),
    /// It couldn't be read: nothing can be told from it.
    Unreadable,
}

/// What [`mac_unset`] reads on a Mac.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Clone, Copy, Debug)]
pub struct MacFacts<'a> {
    /// The system daemon is installed (`sudo validator service install`).
    pub daemon: bool,
    /// The updater's LaunchAgent.
    pub plist: MacPlist<'a>,
    /// This program; `None` when the system can't say.
    pub program: Option<&'a Path>,
    /// How long this validator has run without seeing the updater run
    /// ([`Quiet`]).
    pub quiet: u64,
}

/// On a Mac: why the updater doesn't run. [`MAC_DAEMON`] while the system
/// daemon runs the validator: the app takes the updater off there.
/// [`MAC_NOT_SET_UP`] for an agent that is missing or runs another program
/// than this one, once this validator has run for [`MAC_SETUP_GRACE`] (the
/// app writes it just after it starts the validator); an agent or a program
/// that can't be read is taken as set up. Else [`MAC_NO_UPDATER`] after
/// [`UPDATER_FRESH`]. So a Mac never says to restart the computer. `same`
/// tells two paths of one file apart from two files (a link in either),
/// asked only when the two differ as written. [`view`] takes any of them
/// only while no updater status is current.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn mac_unset(f: MacFacts<'_>, same: &dyn Fn(&Path, &Path) -> bool) -> Option<&'static str> {
    if f.daemon {
        return Some(MAC_DAEMON);
    }
    let set_up = match (f.plist, f.program) {
        (MacPlist::Missing, _) => false,
        (MacPlist::Read(b), Some(me)) => {
            plist_program(b).is_some_and(|p| Path::new(&p) == me || same(Path::new(&p), me))
        }
        (MacPlist::Read(_) | MacPlist::Unreadable, _) => true,
    };
    if !set_up && f.quiet >= MAC_SETUP_GRACE {
        return Some(MAC_NOT_SET_UP);
    }
    (f.quiet >= UPDATER_FRESH).then_some(MAC_NO_UPDATER)
}

/// [`mac_unset`] on this Mac: the system daemon's file, the agent's file in
/// `$HOME` (at most 64 KiB), and this program.
#[cfg(target_os = "macos")]
fn mac_unset_here(quiet: u64) -> Option<&'static str> {
    use std::io::Read as _;
    let daemon = Path::new("/Library/LaunchDaemons/io.6529.validator.plist").exists();
    let program = std::env::current_exe().ok();
    let home = std::env::var_os("HOME").filter(|h| !h.is_empty());
    let path = home.map(|h| Path::new(&h).join("Library").join("LaunchAgents").join(MAC_UPDATER_PLIST));
    let mut bytes = Vec::new();
    let read = path.map(|p| std::fs::File::open(p).and_then(|f| f.take(64 * 1024).read_to_end(&mut bytes)));
    let plist = match read {
        Some(Ok(_)) => MacPlist::Read(&bytes),
        Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => MacPlist::Missing,
        _ => MacPlist::Unreadable,
    };
    let same =
        |a: &Path, b: &Path| matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y);
    mac_unset(MacFacts { daemon, plist, program: program.as_deref(), quiet }, &same)
}

/// On a Mac app's install: [`mac_unset`]. On Windows: [`NOT_SET_UP`] when
/// the program the updater's task runs isn't there. Its folder lets every
/// account read it, so the validator's service can tell; any answer but
/// "not found" says nothing. Then [`UPDATER_FOLDERS`] when a folder the
/// updater checks at each run would stop it, as far as the service can
/// read them (`updater::windows::folders_stop_updater`): its program's, the
/// installed program's (this program's own), and its own folder, which the
/// service may read only when it fails. `quiet`: how long this validator
/// has run without seeing the updater run ([`Quiet`]).
pub fn updater_unset(install: node_api::install::Install, quiet: u64) -> Option<&'static str> {
    #[cfg(target_os = "macos")]
    if install == node_api::install::Install::MacApp {
        return mac_unset_here(quiet);
    }
    let _ = quiet;
    let windows = cfg!(windows) && install == node_api::install::Install::Windows;
    if !windows {
        return None;
    }
    let exe = std::path::PathBuf::from(crate::service::windows_updater_exe());
    if matches!(std::fs::metadata(&exe), Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        return Some(NOT_SET_UP);
    }
    #[cfg(windows)]
    {
        let installed = std::env::current_exe().ok().and_then(|p| p.parent().map(std::path::Path::to_path_buf));
        let own = node_api::install::updater_dir_here(node_api::install::Install::Windows);
        if let (Some(program_dir), Some(installed), Some(own)) = (exe.parent(), installed, own) {
            match crate::updater::windows::folders_stop_updater(program_dir, &installed, &own) {
                Some(crate::updater::windows::StopFolder::Installed) => return Some(INSTALLED_FOLDER),
                Some(crate::updater::windows::StopFolder::Updater) => return Some(UPDATER_FOLDERS),
                None => {}
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::sm::auto::{Fault, Outcome};

    fn dl(state: FetchState) -> DownloadView {
        DownloadView {
            state,
            version: "0.1.0-rc.15".into(),
            name: "a.exe".into(),
            size: 1,
            sha256: "b".repeat(64),
            path: None,
            started_unix: 0,
            finished_unix: None,
            error: None,
            superseded: false,
            ..DownloadView::default()
        }
    }

    fn status(shown: Shown, ran: u64) -> UpdaterStatus {
        UpdaterStatus {
            format: node_api::install::UPDATER_FORMAT,
            updater: "0.1.0-rc.14".into(),
            ran_unix: ran,
            shown,
            waiting_for: None,
            blocked: Some("Ask an administrator.".into()),
            refused: None,
            back_ready: None,
            back_waits: None,
            checking: None,
            skipped: None,
            skipped_for: None,
        }
    }

    /// Every release, urgent or not, downloads within 30 minutes of the
    /// node first holding it (the owner, 22 November 2026).
    #[test]
    fn the_wait_is_random_within_its_bounds_and_kept() {
        assert_eq!(WAIT_MAX, 30 * 60);
        assert_eq!(wait(0), 0);
        assert_eq!(wait(WAIT_MAX - 1), WAIT_MAX - 1);
        assert_eq!(wait(WAIT_MAX), 0);
        assert!(wait(u64::MAX) < WAIT_MAX);
        let d = due(None, "0.1.0-rc.15", "bb", 1_000, 7);
        assert_eq!((d.first_seen_unix, d.download_at_unix), (1_000, 1_007));
        // Kept across restarts, while the same file is offered.
        assert_eq!(due(Some(&d), "0.1.0-rc.15", "bb", 9_000, 99), d);
        // Another file, or another release: drawn again.
        assert_eq!(due(Some(&d), "0.1.0-rc.15", "cc", 9_000, 0).download_at_unix, 9_000);
        assert_eq!(due(Some(&d), "0.1.0-rc.16", "bb", 9_000, 5).download_at_unix, 9_005);
        let r = retry(&d, 5_000, 30, None);
        assert_eq!((r.download_at_unix, r.failures), (5_000 + RETRY + 30, 1));
        // A record an earlier release wrote, with its field for a release
        // turned urgent, reads back; one this release writes has none.
        let old = concat!(
            r#"{"format":1,"due":{"version":"0.1.0-rc.26","sha256":"bb","first_seen_unix":1000,"#,
            r#""download_at_unix":1007,"failures":0,"attempted_unix":null,"urgent":true}}"#
        );
        let k: Kept = serde_json::from_str(old).unwrap();
        assert_eq!(k.due.as_ref().map(|d| (d.first_seen_unix, d.download_at_unix)), Some((1_000, 1_007)));
        assert!(!String::from_utf8(k.bytes()).unwrap().contains("urgent"));
    }

    #[test]
    fn a_download_starts_when_due_and_waits_after_a_failure() {
        const AT: u64 = 600;
        let d = due(None, "0.1.0-rc.15", "bb", 0, AT);
        assert_eq!(step(&d, None, false, AT - 1), Step::Wait);
        assert_eq!(step(&d, None, false, AT), Step::Start);
        let started = Due { attempted_unix: Some(AT), ..d.clone() };
        assert_eq!(step(&started, Some(FetchState::Downloading), true, AT + 5), Step::Wait);
        assert_eq!(step(&started, Some(FetchState::Ready), false, AT + 5), Step::Wait);
        // Failed, cancelled, or the node restarted with nothing on disk:
        // later, not at once.
        assert_eq!(step(&started, Some(FetchState::Failed), true, AT + 5), Step::Retry);
        assert_eq!(step(&started, None, false, AT + 5), Step::Retry);
        // Restarted mid-download: it resumes at once.
        assert_eq!(step(&started, None, true, AT + 5), Step::Start);
        assert_eq!(step(&d, None, true, AT - 1), Step::Wait);
        let again = retry(&started, AT + 5, 0, None);
        assert_eq!(step(&again, None, false, AT + 5 + RETRY), Step::Start);
        // Update now's download of it: before its own time, nothing counts;
        // once that time has come, it counts as started, so a Cancel or
        // Remove after it waits an hour or two, not 30 seconds.
        assert_eq!(by_hand(d.clone(), Some(FetchState::Downloading), AT - 1), d);
        assert_eq!(by_hand(d.clone(), None, AT + 5), d);
        assert_eq!(by_hand(d.clone(), Some(FetchState::Failed), AT + 5), d);
        let hand = by_hand(d.clone(), Some(FetchState::Downloading), AT + 5);
        assert_eq!(hand.attempted_unix, Some(AT + 5));
        assert_eq!(by_hand(hand.clone(), Some(FetchState::Ready), AT + 9), hand, "counted once");
        assert_eq!(step(&hand, None, false, AT + 6), Step::Retry, "cancelled");
        assert_eq!(step(&hand, None, true, AT + 6), Step::Start, "a part on disk resumes");
        assert_eq!(by_hand(started.clone(), Some(FetchState::Downloading), AT + 5), started, "its own start");
    }

    /// On probation after an automatic install, the view carries what the
    /// updater checks the release through, and about when; not from an
    /// updater that hasn't run within the hour, nor while it installs.
    #[test]
    fn the_view_says_which_vote_checks_the_release_just_installed() {
        let c = node_api::sm::auto::Checking { version: "0.1.0-rc.15".into(), at_unix: 99_000 };
        let on = |shown, ran| Updater {
            status: Some(UpdaterStatus { checking: Some(c.clone()), ..status(shown, ran) }),
            result: None,
        };
        let v = |u: &Updater| view(true, true, &Kept::default(), None, None, u, 0, None, 10_000, 10_000, None);
        let idle = v(&on(Shown::Idle, 9_990));
        assert_eq!((idle.state.as_str(), idle.vote_check), (AUTO_IDLE, Some(c.clone())));
        assert_eq!(v(&on(Shown::Idle, 10_000 - UPDATER_FRESH)).vote_check, None, "an updater that doesn't run");
        assert_eq!(v(&on(Shown::Installing, 9_990)).vote_check, None);
        let off =
            view(false, true, &Kept::default(), None, None, &on(Shown::Idle, 9_990), 0, None, 10_000, 10_000, None);
        assert_eq!(off.vote_check, None, "turned off: the probation ends");
        // A newer release downloaded meanwhile waits for that check, and
        // says so, not that it installs within 15 minutes.
        let b64 = "b".repeat(64);
        let offer = Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let held = Updater {
            status: Some(UpdaterStatus {
                checking: Some(node_api::sm::auto::Checking { version: "0.1.0-rc.14".into(), at_unix: 99_000 }),
                ..status(Shown::Idle, 9_990)
            }),
            result: None,
        };
        let ready = view(
            true,
            true,
            &Kept::default(),
            offer,
            Some(&dl(FetchState::Ready)),
            &held,
            0,
            None,
            10_000,
            10_000,
            None,
        );
        assert_eq!(
            (ready.state.as_str(), ready.waiting_for.as_deref()),
            (
                AUTO_READY,
                Some("It installs once this validator has checked 0.1.0-rc.14 through its first day's vote, about 03:30 UTC.")
            )
        );
    }

    #[test]
    fn the_view_says_where_the_next_release_is() {
        let kept = Kept {
            format: FORMAT,
            due: Some(due(None, "0.1.0-rc.15", &"b".repeat(64), 9_000, 1_500)),
            ..Kept::default()
        };
        let b64 = "b".repeat(64);
        let offer = || Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let fresh = Updater { status: Some(status(Shown::Idle, 9_990)), result: None };
        // Protocol time at 05:33, away from the hold around the vote.
        let v = |on, check, d: Option<&DownloadView>, u: &Updater| {
            view(on, check, &kept, offer(), d, u, UPDATER_FRESH, None, 10_000, 20_000, None)
        };
        assert_eq!(v(false, true, None, &fresh).state, AUTO_OFF);
        assert_eq!(v(true, false, None, &fresh).state, AUTO_OFF);
        // Off while Windows waits to go back: said too.
        let back = node_api::sm::auto::back_restart_wait("0.1.0-rc.14");
        let backs = Updater {
            status: Some(UpdaterStatus { waiting_for: Some(back.clone()), ..status(Shown::Installing, 9_990) }),
            result: None,
        };
        assert_eq!(v(false, true, None, &backs).waiting_for, Some(back.clone()));
        // A restart that has happened, before the updater's next run says
        // so: what comes next.
        let rws = node_api::sm::auto::restart_wait("0.1.0-rc.15");
        let rw = Some(rws.as_str());
        let check = Some("Checking that 0.1.0-rc.15 runs properly.".to_string());
        assert_eq!(as_of_now(rw, "0.1.0-rc.15", false, None), check, "installed and running: the check");
        assert_eq!(as_of_now(rw, "0.1.0-rc.15", true, None), check, "a newer release listed meanwhile");
        // A release installed by hand during a way back's wait: nothing.
        assert_eq!(as_of_now(Some(&back), "0.1.0-rc.16", true, Some("0.1.0-rc.15")), None);
        assert_eq!(as_of_now(rw, "0.1.0-rc.14", true, None).as_deref(), rw, "not yet restarted");
        // Restarted since the updater's last run, and the release before
        // still runs: said as such, not as a step to restart again.
        let restarted = Some(restarted_line("0.1.0-rc.14"));
        assert_eq!(as_of_now_since(rw, "0.1.0-rc.14", true, None, true), restarted);
        assert_eq!(node_api::sm::auto::restart_for(&restarted_line("0.1.0-rc.14")), None, "not a step");
        assert_eq!(
            restarted_line("0.1.0-rc.14"),
            "Windows has restarted, and 0.1.0-rc.14 still runs. The updater looks at it within 5 minutes."
        );
        assert_eq!(as_of_now_since(rw, "0.1.0-rc.15", true, None, true), check, "installed: the check");
        // Going back: the release that wasn't healthy still runs after it.
        assert_eq!(
            as_of_now_since(Some(&back), "0.1.0-rc.15", true, Some("0.1.0-rc.15"), true),
            Some(restarted_line("0.1.0-rc.15"))
        );
        assert_eq!(
            as_of_now(Some(&back), "0.1.0-rc.14", true, Some("0.1.0-rc.15")).as_deref(),
            Some("Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly.")
        );
        assert_eq!(as_of_now(Some(&back), "0.1.0-rc.15", false, Some("0.1.0-rc.15")), Some(back.clone()), "before");
        // Off with Windows' restart still to come: said, as Windows
        // finishes it all the same.
        let restart = Updater {
            status: Some(UpdaterStatus {
                waiting_for: Some(node_api::sm::auto::restart_wait("0.1.0-rc.15")),
                ..status(Shown::Installing, 9_990)
            }),
            result: None,
        };
        let off = v(false, true, None, &restart);
        assert_eq!(
            (off.state.as_str(), off.waiting_for.as_deref()),
            (AUTO_OFF, Some(node_api::sm::auto::restart_wait("0.1.0-rc.15").as_str()))
        );
        assert_eq!(v(false, true, None, &fresh).waiting_for, None);
        let w = v(true, true, None, &fresh);
        assert_eq!((w.state.as_str(), w.download_at), (AUTO_WAITING, Some(20_000 + 9_000 + 1_500 - 10_000)));
        assert_eq!(v(true, true, Some(&dl(FetchState::Downloading)), &fresh).state, AUTO_DOWNLOADING);
        let r = v(true, true, Some(&dl(FetchState::Ready)), &fresh);
        assert_eq!((r.state.as_str(), r.waiting_for), (AUTO_READY, None));
        // An updater that hasn't run for an hour is said.
        let stale = Updater { status: Some(status(Shown::Idle, 10_000 - UPDATER_FRESH)), result: None };
        assert_eq!(v(true, true, Some(&dl(FetchState::Ready)), &stale).waiting_for.as_deref(), Some(NO_UPDATER));
        assert_eq!(
            v(true, true, Some(&dl(FetchState::Ready)), &Updater::default()).waiting_for.as_deref(),
            Some(NO_UPDATER)
        );
        // Not before the validator itself has run for an hour without
        // seeing it run: a laptop that slept for hours isn't told to
        // restart before the updater's next run.
        let woke = view(
            true,
            true,
            &kept,
            offer(),
            Some(&dl(FetchState::Ready)),
            &stale,
            UPDATER_FRESH - 1,
            None,
            10_000,
            20_000,
            None,
        );
        assert_eq!((woke.state.as_str(), woke.waiting_for), (AUTO_READY, None));
        // No updater set up here: blocked, with why, not "Restart this
        // computer"; an updater that ran within the hour comes first.
        let unset = view(
            true,
            true,
            &kept,
            offer(),
            Some(&dl(FetchState::Ready)),
            &stale,
            UPDATER_FRESH,
            Some(NOT_SET_UP),
            10_000,
            20_000,
            None,
        );
        assert_eq!((unset.state.as_str(), unset.blocked.as_deref()), (AUTO_BLOCKED, Some(NOT_SET_UP)));
        let ran = view(
            true,
            true,
            &kept,
            offer(),
            Some(&dl(FetchState::Ready)),
            &fresh,
            UPDATER_FRESH,
            Some(NOT_SET_UP),
            10_000,
            20_000,
            None,
        );
        assert_eq!(ran.state, AUTO_READY);
        // What the updater shows comes first.
        let b = v(true, true, None, &Updater { status: Some(status(Shown::Blocked, 9_990)), result: None });
        assert_eq!((b.state.as_str(), b.blocked.as_deref()), (AUTO_BLOCKED, Some("Ask an administrator.")));
        assert_eq!(
            v(true, true, None, &Updater { status: Some(status(Shown::Installing, 9_990)), result: None }).state,
            AUTO_INSTALLING
        );
        // Nothing newer: idle.
        assert_eq!(
            view(true, true, &kept, None, None, &fresh, UPDATER_FRESH, None, 10_000, 5_000, None).state,
            AUTO_IDLE
        );
    }

    /// The updater's LaunchAgent as the app writes it (crates/app
    /// `update::updater_plist`), for `validator` and `data`, escaped as the
    /// app escapes them.
    fn app_plist(validator: &str, data: &str) -> String {
        let x = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
        let (v, d) = (x(validator), x(data));
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
             \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>Label</key>\n\
             \t<string>io.6529.validator.updater</string>\n\t<key>ProgramArguments</key>\n\t<array>\n\t\t<string>{v}\
             </string>\n\t\t<string>update</string>\n\t\t<string>install-ready</string>\n\t\t<string>--data-dir</string>\n\
             \t\t<string>{d}</string>\n\t</array>\n\t<key>StartInterval</key>\n\t<integer>900</integer>\n</dict>\n\
             </plist>\n"
        )
    }

    /// The app's own template still lists the program first in
    /// ProgramArguments, as [`plist_program`] reads it.
    #[test]
    fn the_apps_updater_agent_names_its_program_first() {
        let app = include_str!("../../app/src/update.rs");
        let at = app.find("<key>ProgramArguments</key>").expect("the app's updater plist");
        let rest: String = app[at..].split_whitespace().take(3).collect::<Vec<_>>().join(" ");
        assert_eq!(rest, "<key>ProgramArguments</key> <array> <string>{v}</string>");
        let p = app_plist("/Applications/6529 Validator.app/Contents/Resources/validator", "/Users/a/d");
        assert_eq!(
            plist_program(p.as_bytes()).as_deref(),
            Some("/Applications/6529 Validator.app/Contents/Resources/validator")
        );
    }

    /// The program in the plist, read back as written: escaped characters,
    /// numbered ones, and nothing from a file of another shape.
    #[test]
    fn the_plists_program_reads_back() {
        let odd = "/Users/a & <b>/Apps/6529 Validator.app/Contents/Resources/validator";
        assert_eq!(plist_program(app_plist(odd, "/d").as_bytes()).as_deref(), Some(odd));
        let numbered = "<key>ProgramArguments</key><array><string>/A&#47;b&#x26;c</string></array>";
        assert_eq!(plist_program(numbered.as_bytes()).as_deref(), Some("/A/b&c"));
        for bad in [
            "",
            "bplist00\u{1}\u{2}",
            "<key>Program</key><string>/x</string>",
            "<key>ProgramArguments</key><string>/x</string>",
            "<key>ProgramArguments</key><array><string></string></array>",
            "<key>ProgramArguments</key><array><string>/x &nbsp; y</string></array>",
            "<key>ProgramArguments</key><array><string>/x &amp y</string></array>",
            "<key>ProgramArguments</key><array><string>/x<y/></string></array>",
            "<key>ProgramArguments</key><array><string>/x",
        ] {
            assert_eq!(plist_program(bad.as_bytes()), None, "{bad:?}");
        }
        assert_eq!(plist_program(&[0xff, 0xfe, 0x00]), None);
    }

    /// rc.26: a Mac whose updater isn't set up says to open the app, after
    /// the app's few seconds to write it; one set up that hasn't run for an
    /// hour says to open the app too, never to restart the computer.
    #[test]
    fn a_mac_says_why_its_updater_doesnt_run() {
        let me = Path::new("/Applications/6529 Validator.app/Contents/Resources/validator");
        let ours = app_plist(&me.display().to_string(), "/Users/a/Library/Application Support/6529-validator");
        let moved = app_plist("/Users/a/Downloads/6529 Validator.app/Contents/Resources/validator", "/d");
        let never = |_: &Path, _: &Path| false;
        let facts = |plist, quiet| MacFacts { daemon: false, plist, program: Some(me), quiet };
        let unset = |p, q| mac_unset(facts(p, q), &never);
        // Missing, or another program's: once the grace has passed.
        for p in [MacPlist::Missing, MacPlist::Read(moved.as_bytes()), MacPlist::Read(b"bplist00")] {
            assert_eq!(unset(p, 0), None, "{p:?}");
            assert_eq!(unset(p, MAC_SETUP_GRACE - 1), None, "{p:?}");
            assert_eq!(unset(p, MAC_SETUP_GRACE), Some(MAC_NOT_SET_UP), "{p:?}");
            assert_eq!(unset(p, UPDATER_FRESH * 5), Some(MAC_NOT_SET_UP), "{p:?}: the step that helps");
        }
        // Set up: nothing until an hour without a run.
        for p in [MacPlist::Read(ours.as_bytes()), MacPlist::Unreadable] {
            assert_eq!(unset(p, MAC_SETUP_GRACE), None, "{p:?}");
            assert_eq!(unset(p, UPDATER_FRESH - 1), None, "{p:?}");
            assert_eq!(unset(p, UPDATER_FRESH), Some(MAC_NO_UPDATER), "{p:?}");
        }
        // The same program through a link: set up.
        let linked = |a: &Path, b: &Path| a.starts_with("/Users/a/Downloads") && b == me;
        assert_eq!(mac_unset(facts(MacPlist::Read(moved.as_bytes()), MAC_SETUP_GRACE), &linked), None);
        // This program unknown: the agent counts as set up, and the hour's
        // silence is said all the same, never "Restart this computer".
        let unknown = |q| MacFacts { program: None, ..facts(MacPlist::Read(moved.as_bytes()), q) };
        assert_eq!(mac_unset(unknown(MAC_SETUP_GRACE), &never), None);
        assert_eq!(mac_unset(unknown(UPDATER_FRESH), &never), Some(MAC_NO_UPDATER));
        // The system daemon: by hand, at once, whatever the agent says.
        for p in [MacPlist::Missing, MacPlist::Read(ours.as_bytes())] {
            assert_eq!(mac_unset(MacFacts { daemon: true, ..facts(p, 0) }, &never), Some(MAC_DAEMON), "{p:?}");
        }
        assert!(!MAC_DAEMON.contains("Restart") && !node_api::install::mac_needs_app(MAC_DAEMON));
        assert_eq!(
            MAC_NOT_SET_UP, "Open the 6529 Validator app once to set up automatic updates.",
            "the coordinator's words"
        );
        assert!(!MAC_NO_UPDATER.contains("Restart") && MAC_NO_UPDATER.contains("Open the 6529 Validator app"));
        // Off the Mac app, the Mac's check never runs.
        assert_eq!(updater_unset(node_api::install::Install::Deb(node_api::install::DebArch::Amd64), u64::MAX), None);
    }

    /// The Mac's lines show as BLOCKED in every state an install would
    /// follow, while no updater status is current; with automatic updates
    /// off, off; an updater that ran within the hour comes first.
    #[test]
    fn a_mac_without_its_updater_is_blocked_in_every_state() {
        let b64 = "b".repeat(64);
        let kept = Kept { format: FORMAT, due: Some(due(None, "0.1.0-rc.15", &b64, 9_000, 1_500)), ..Kept::default() };
        let offer = || Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let stale = Updater { status: Some(status(Shown::Idle, 10_000 - UPDATER_FRESH)), result: None };
        let fresh = Updater { status: Some(status(Shown::Idle, 9_990)), result: None };
        let downloading = dl(FetchState::Downloading);
        let ready = dl(FetchState::Ready);
        for why in [MAC_NO_UPDATER, MAC_NOT_SET_UP] {
            for (name, o, d) in [
                ("idle", None, None),
                ("waiting", offer(), None),
                ("downloading", offer(), Some(&downloading)),
                ("ready", offer(), Some(&ready)),
            ] {
                for u in [&stale, &Updater::default()] {
                    let v = view(true, true, &kept, o.clone(), d, u, UPDATER_FRESH, Some(why), 10_000, 20_000, None);
                    assert_eq!((v.state.as_str(), v.blocked.as_deref()), (AUTO_BLOCKED, Some(why)), "{name}");
                    assert_eq!(v.waiting_for, None, "{name}: never Restart this computer");
                }
                let ran = view(true, true, &kept, o.clone(), d, &fresh, UPDATER_FRESH, Some(why), 10_000, 20_000, None);
                assert_ne!(ran.state, AUTO_BLOCKED, "{name}: an updater that ran within the hour");
                let off = view(false, true, &kept, o, d, &stale, UPDATER_FRESH, Some(why), 10_000, 20_000, None);
                assert_eq!((off.state.as_str(), off.blocked), (AUTO_OFF, None), "{name}");
            }
        }
    }

    /// rc.26: an automatic download that didn't work keeps why, across a
    /// restart of the node, and the page says it while the next try
    /// waits; a cancelled one, or a new try, has nothing to say.
    #[test]
    fn a_failed_automatic_download_says_why_while_the_next_try_waits() {
        let b64 = "b".repeat(64);
        let d = due(None, "0.1.0-rc.15", &b64, 9_000, 0);
        let why = "Tor isn't connected yet, and this validator downloads nothing without it";
        let failed = retry(&Due { attempted_unix: Some(9_000), ..d.clone() }, 9_100, 60, Some(why.into()));
        assert_eq!(
            (failed.last_error.as_deref(), failed.download_at_unix, failed.failures),
            (Some(why), 9_100 + RETRY + 60, 1)
        );
        assert_eq!(retry(&failed, 9_200, 0, None).last_error, None, "cancelled: nothing to say");
        // Kept across a restart; a record without it reads as before, and
        // one with none writes none.
        let k = Kept { format: FORMAT, due: Some(failed.clone()), ..Kept::default() };
        assert_eq!(serde_json::from_slice::<Kept>(&k.bytes()).unwrap(), k);
        let plain = Kept { format: FORMAT, due: Some(d.clone()), ..Kept::default() };
        assert!(!String::from_utf8(plain.bytes()).unwrap().contains("last_error"));
        // WAITING says it, with the next try's time; Update now's own failed
        // download of the file too.
        let offer = || Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let fresh = Updater { status: Some(status(Shown::Idle, 9_990)), result: None };
        let failed_dl = dl(FetchState::Failed);
        for d in [None, Some(&failed_dl)] {
            let v = view(true, true, &k, offer(), d, &fresh, 0, None, 10_000, 20_000, None);
            assert_eq!((v.state.as_str(), v.last_error.as_deref()), (AUTO_WAITING, Some(why)), "{d:?}");
            assert_eq!(v.download_at, Some(20_000 + failed.download_at_unix - 10_000));
        }
        // Downloading again, or ready: not said; nor of another file.
        for s in [FetchState::Downloading, FetchState::Ready] {
            let x = dl(s);
            assert_eq!(view(true, true, &k, offer(), Some(&x), &fresh, 0, None, 10_000, 20_000, None).last_error, None);
        }
        let c64 = "c".repeat(64);
        let other = Some(Offer { version: "0.1.0-rc.15", sha256: &c64 });
        assert_eq!(view(true, true, &k, other, None, &fresh, 0, None, 10_000, 20_000, None).last_error, None);
    }

    /// rc.26: what the updater skipped, as its current status says, blocks
    /// a release the node would otherwise say installs by itself; with
    /// nothing to install, or an updater that hasn't run within the hour,
    /// nothing is said; its own blocked line and an install under way come
    /// first.
    #[test]
    fn what_the_updater_skipped_blocks_the_release_it_wont_install() {
        let b64 = "b".repeat(64);
        let kept = Kept { format: FORMAT, due: Some(due(None, "0.1.0-rc.15", &b64, 9_000, 1_500)), ..Kept::default() };
        let offer = || Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let line = "0.1.0-rc.15 is older than the 6529 chain needs now, so it doesn't install by itself.";
        let skipping = |shown, ran| Updater {
            status: Some(UpdaterStatus { skipped: Some(line.into()), blocked: None, ..status(shown, ran) }),
            result: None,
        };
        let ready = dl(FetchState::Ready);
        let downloading = dl(FetchState::Downloading);
        for d in [None, Some(&downloading), Some(&ready)] {
            let v = view(true, true, &kept, offer(), d, &skipping(Shown::Idle, 9_990), 0, None, 10_000, 20_000, None);
            assert_eq!((v.state.as_str(), v.blocked.as_deref()), (AUTO_BLOCKED, Some(line)), "{d:?}");
            assert_eq!(v.waiting_for, None);
            // The config.toml case: the updater shows Off.
            let off = view(true, true, &kept, offer(), d, &skipping(Shown::Off, 9_990), 0, None, 10_000, 20_000, None);
            assert_eq!(off.state, AUTO_BLOCKED);
        }
        let idle = view(true, true, &kept, None, None, &skipping(Shown::Idle, 9_990), 0, None, 10_000, 20_000, None);
        assert_eq!((idle.state.as_str(), idle.blocked), (AUTO_IDLE, None), "nothing to install");
        let stale = skipping(Shown::Idle, 10_000 - UPDATER_FRESH);
        let old = view(true, true, &kept, offer(), Some(&ready), &stale, 0, None, 10_000, 20_000, None);
        assert_eq!(old.state, AUTO_READY, "an updater that hasn't run within the hour says nothing now");
        let installing =
            view(true, true, &kept, offer(), None, &skipping(Shown::Installing, 9_990), 0, None, 10_000, 20_000, None);
        assert_eq!(installing.state, AUTO_INSTALLING);
        let blocked = Updater {
            status: Some(UpdaterStatus { skipped: Some(line.into()), ..status(Shown::Blocked, 9_990) }),
            result: None,
        };
        let b = view(true, true, &kept, offer(), None, &blocked, 0, None, 10_000, 20_000, None);
        assert_eq!(b.blocked.as_deref(), Some("Ask an administrator."), "its own blocked line first");
        let off = view(false, true, &kept, offer(), None, &skipping(Shown::Idle, 9_990), 0, None, 10_000, 20_000, None);
        assert_eq!((off.state.as_str(), off.blocked), (AUTO_OFF, None));
        // A line about a release: said while that release is on offer; one
        // about another (a newer list came since that run) says nothing.
        let about = |v: &str| Updater {
            status: Some(UpdaterStatus {
                skipped: Some(line.into()),
                skipped_for: Some(v.into()),
                blocked: None,
                ..status(Shown::Idle, 9_990)
            }),
            result: None,
        };
        let this = view(true, true, &kept, offer(), None, &about("0.1.0-rc.15"), 0, None, 10_000, 20_000, None);
        assert_eq!(this.blocked.as_deref(), Some(line));
        let other = view(true, true, &kept, offer(), None, &about("0.1.0-rc.14"), 0, None, 10_000, 20_000, None);
        assert_eq!((other.state.as_str(), other.blocked), (AUTO_WAITING, None));
    }

    #[test]
    fn the_time_without_the_updater_counts_only_while_awake() {
        use std::time::{Duration, Instant};
        let t = Instant::now();
        let mut q = Quiet::default();
        assert_eq!(q.look(None, t), 0);
        // Looks every second for 50 minutes.
        let mut now = t;
        for _ in 0..3000 {
            now += Duration::from_secs(1);
            q.look(None, now);
        }
        assert_eq!(q.look(None, now), 3000);
        // Three hours asleep: not counted.
        now += Duration::from_secs(3 * 3600);
        assert_eq!(q.look(None, now), 3000);
        for _ in 0..600 {
            now += Duration::from_secs(1);
            q.look(None, now);
        }
        assert_eq!(q.look(None, now), UPDATER_FRESH);
        // The updater ran: from zero again.
        assert_eq!(q.look(Some(42), now + Duration::from_secs(1)), 0);
        assert_eq!(q.look(Some(42), now + Duration::from_secs(61)), 60);
    }

    /// 0.31.1: past this release's deadline, or while the chain stopped as
    /// it is too old, the download isn't held for the vote: it starts when
    /// due, and the page's time says so. Otherwise the hold stands.
    #[test]
    fn an_overdue_release_downloads_through_the_vote() {
        let day = 20_788 * 86_400;
        let vote = day + 86_400;
        let soon = node_api::install::RESTART_SOON_SECS;
        let end = vote + node_api::install::VOTE_DAY_SECS;
        for at in [vote - soon, vote - 1, vote, end - 1] {
            assert_eq!(hold_end(at, false), Some(end), "held at {at}");
            assert_eq!(hold_end(at, true), None, "overdue at {at}");
            assert_eq!(start_at_for(at, at, true), at);
            assert!(start_at_for(at, at, false) >= end);
        }
        let d = Due {
            version: "0.31.0".into(),
            sha256: "ab".into(),
            first_seen_unix: vote - 600,
            download_at_unix: vote - 600,
            failures: 0,
            attempted_unix: None,
            last_error: None,
        };
        assert_eq!(step_held_for(&d, None, false, vote - 600, vote - 600, false), Step::Wait, "held");
        assert_eq!(step_held_for(&d, None, false, vote - 600, vote - 600, true), Step::Start, "overdue: now");
        let kept = Kept { due: Some(d.clone()), ..Kept::default() };
        let offer = || Some(Offer { version: "0.31.0", sha256: "ab" });
        let u = Updater::default();
        let shown = |overdue| {
            view_held(true, true, &kept, offer(), None, &u, 0, None, vote - 900, vote - 900, None, overdue).download_at
        };
        assert_eq!(shown(true), Some(vote - 600));
        assert!(shown(false).is_some_and(|t| t >= end));
    }

    /// The automatic download doesn't start while the day's vote is near
    /// or under way, in the restart gap's window, and is held no longer
    /// than that; the page says when it starts.
    #[test]
    fn the_download_waits_out_the_vote() {
        let day = 20_767 * 86_400;
        let vote = day + 86_400;
        let (soon, into) = (node_api::install::RESTART_SOON_SECS, node_api::install::VOTE_DAY_SECS);
        let end = vote + into;
        assert_eq!(held_until(vote - soon - 1), None);
        assert_eq!(held_until(vote - soon), Some(end));
        assert_eq!(held_until(vote - 1), Some(end));
        assert_eq!(held_until(vote), Some(end), "the vote under way");
        assert_eq!(held_until(end - 1), Some(end));
        assert_eq!(held_until(end), None, "the restart gap's window is over");
        // Due outside the hold: then, or now when gone by.
        assert_eq!(start_at(day + 3 * 3_600, day + 3 * 3_600), day + 3 * 3_600);
        assert_eq!(start_at(day + 3 * 3_600, day + 5 * 3_600), day + 5 * 3_600);
        // Due inside it: within 30 minutes after it, in the same order,
        // the whole hold squeezed into those 30 minutes.
        assert_eq!(HOLD, soon + into);
        assert_eq!(start_at(vote - soon, vote - soon), end, "its first second: as it ends");
        assert_eq!(start_at(end - 1, end - 1), end + WAIT_MAX - 1, "its last second");
        assert_eq!(start_at(vote - 60, day + 3 * 3_600), end + (soon - 60) * WAIT_MAX / HOLD);
        assert_eq!(start_at(vote + 600, vote + 900), end + (soon + 600) * WAIT_MAX / HOLD);
        assert_eq!(
            start_at(vote - 600, end + 60),
            end + (soon - 600) * WAIT_MAX / HOLD,
            "the same start after the hold"
        );
        // Due before it, and still waiting in it: as it ends.
        assert_eq!(start_at(vote - 5 * 3_600, vote - 600), end);
        assert_eq!(start_at(vote - soon - 1, vote - 600), end);
        // Gone by after it: now.
        assert_eq!(start_at(vote - 60, end + WAIT_MAX + 60), end + WAIT_MAX + 60);
        let mut last = end;
        for due_p in (vote - 2 * soon..end + soon).step_by(60) {
            let s = start_at(due_p, due_p);
            assert!(held_until(s).is_none() && s - due_p <= HOLD, "{due_p}: {s}");
            if held_until(due_p).is_some() {
                assert!((end..end + WAIT_MAX).contains(&s), "{due_p}: {s}");
                assert!(s >= last, "{due_p}: those held keep their order");
                last = s;
            }
        }
        // What auto_tick does: wall clock and protocol time apart.
        let d = due(None, "0.1.0-rc.15", &"b".repeat(64), 9_000, 0);
        let due_w = d.download_at_unix;
        let s = start_at(vote - 600, vote - 600);
        assert_eq!(step_held(&d, None, false, due_w, vote - 600), Step::Wait, "held");
        assert_eq!(step_held(&d, None, false, due_w + (s - 1 - (vote - 600)), s - 1), Step::Wait, "held");
        assert_eq!(step_held(&d, None, false, due_w + (s - (vote - 600)), s), Step::Start, "its start after the hold");
        assert_eq!(step_held(&d, None, false, due_w, vote - 3_600), Step::Start, "an hour before: due now");
        assert_eq!(step_held(&d, None, false, due_w - 1, vote - 3_600), Step::Wait, "not yet due");
        // The page's time is when it starts, never one gone by.
        let b64 = "b".repeat(64);
        let kept = Kept { format: FORMAT, due: Some(d.clone()), ..Kept::default() };
        let offer = Some(Offer { version: "0.1.0-rc.15", sha256: &b64 });
        let fresh = Updater { status: Some(status(Shown::Idle, due_w)), result: None };
        let v = view(true, true, &kept, offer.clone(), None, &fresh, UPDATER_FRESH, None, due_w + 60, vote - 600, None);
        assert_eq!((v.state.as_str(), v.download_at), (AUTO_WAITING, Some(end + (soon - 660) * WAIT_MAX / HOLD)));
        let v = view(true, true, &kept, offer, None, &fresh, UPDATER_FRESH, None, due_w + 60, vote - 3_600, None);
        assert_eq!(v.download_at, Some(vote - 3_600));
    }

    #[test]
    fn the_last_line_shows_until_closed_or_three_days() {
        let result = UpdaterResult {
            format: node_api::install::UPDATER_FORMAT,
            outcome: Outcome::Updated,
            from: "0.1.0-rc.14".into(),
            to: "0.1.0-rc.15".into(),
            at_unix: 1_000,
            line: "Updated to 0.1.0-rc.15.".into(),
            asked: false,
        };
        let u = Updater { status: None, result: Some(result) };
        let at = |kept: &Kept, now| view(true, true, kept, None, None, &u, 0, None, now, now, None).last;
        let k = Kept { format: FORMAT, ..Kept::default() };
        assert_eq!(at(&k, 2_000).unwrap().outcome, AUTO_UPDATED);
        assert_eq!(at(&k, 1_000 + LAST_SHOWN), None);
        let closed = Kept { seen_result_at: Some(1_000), ..k.clone() };
        assert_eq!(at(&closed, 2_000), None);
    }

    /// The updater judged 0.1.0-rc.23 unhealthy and couldn't go back (a
    /// watch that timed out while the Mac's validator wasn't started). A
    /// run of 0.1.0-rc.23 that started after that shows the release runs:
    /// the line goes. While the run that was judged goes on, it stays.
    #[test]
    fn a_failure_of_the_running_release_goes_once_a_later_run_serves_the_page() {
        let line = node_api::sm::auto::not_allowed_line("0.1.0-rc.21", "0.1.0-rc.23");
        let failed = UpdaterResult {
            format: node_api::install::UPDATER_FORMAT,
            outcome: Outcome::Failed,
            from: "0.1.0-rc.21".into(),
            to: "0.1.0-rc.23".into(),
            at_unix: 1_000,
            line: line.clone(),
            asked: false,
        };
        let shown = |r: &UpdaterResult, release: &str, started_unix: u64| {
            let u = Updater { status: None, result: Some(r.clone()) };
            let run = Some(ThisRun { release, started_unix });
            view(true, true, &Kept::default(), None, None, &u, 0, None, 2_000, 2_000, run).last
        };
        // This run started before the verdict: the line shows.
        let before = shown(&failed, "0.1.0-rc.23", 900).expect("shown");
        assert_eq!((before.outcome.as_str(), before.line.as_str()), (AUTO_FAILED, line.as_str()));
        assert!(shown(&failed, "0.1.0-rc.23", 1_000).is_some(), "the same second: not after");
        // It started after, and has answered for the updater's 2 minutes:
        // hidden.
        assert_eq!(shown(&failed, "0.1.0-rc.23", 1_001), None);
        // A Go back the holder asked that failed (from: the release asked
        // for; to: the one that still runs): it says nothing of that
        // release's health, and stays after a later run.
        let asked = UpdaterResult {
            from: "0.1.0-rc.22".into(),
            line:
                "You asked to go back from 0.1.0-rc.23 to 0.1.0-rc.22, and it didn't work: x. 0.1.0-rc.23 still runs."
                    .into(),
            asked: true,
            ..failed.clone()
        };
        let still = shown(&asked, "0.1.0-rc.23", 1_001).expect("shown");
        assert!(still.asked && still.line == asked.line, "{still:?}");
        // A run younger than that, as one that keeps crashing: shown.
        let young = |started: u64, now: u64| {
            let u = Updater { status: None, result: Some(failed.clone()) };
            let run = Some(ThisRun { release: "0.1.0-rc.23", started_unix: started });
            view(true, true, &Kept::default(), None, None, &u, 0, None, now, now, run).last
        };
        assert!(young(1_500, 1_500 + node_api::sm::auto::HEALTHY_SECS - 1).is_some(), "not yet healthy");
        assert_eq!(young(1_500, 1_500 + node_api::sm::auto::HEALTHY_SECS), None);
        // Another release runs (the one before, or one installed since):
        // the line is about a release that isn't running, and shows.
        assert!(shown(&failed, "0.1.0-rc.21", 1_500).is_some());
        // A release that was updated to, or went back from, says so as
        // before, whatever the run.
        for outcome in [Outcome::Updated, Outcome::RolledBack] {
            let r = UpdaterResult { outcome, ..failed.clone() };
            assert!(shown(&r, "0.1.0-rc.23", 1_500).is_some(), "{outcome:?}");
        }
        // That the first day's vote went wrong stays after a restart: a run
        // that starts doesn't show the vote went right.
        for f in [Fault::OtherRoot, Fault::NotSigned, Fault::NotComputed] {
            let line = node_api::sm::auto::no_back_vote_line("0.1.0-rc.21", "0.1.0-rc.23", f);
            let vote = UpdaterResult { line, ..failed.clone() };
            assert!(shown(&vote, "0.1.0-rc.23", 1_500).is_some(), "{f:?}");
        }
        // No run given: as before.
        let u = Updater { status: None, result: Some(failed.clone()) };
        assert!(view(true, true, &Kept::default(), None, None, &u, 0, None, 2_000, 2_000, None).last.is_some());
    }

    #[test]
    fn the_record_reads_back_and_a_bad_one_is_empty() {
        let d = std::env::temp_dir().join(format!("validator-autodl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(Kept::read(&d), Kept { format: FORMAT, ..Kept::default() });
        let k = Kept { format: FORMAT, seen_result_at: Some(5), due: Some(due(None, "v", "s", 1, 2)), way_back: None };
        std::fs::write(d.join(FILE), k.bytes()).unwrap();
        assert_eq!(Kept::read(&d), k);
        std::fs::write(d.join(FILE), b"{\"format\":2}").unwrap();
        assert_eq!(Kept::read(&d).due, None);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_refusal_without_a_file_refuses_every_file_of_its_release() {
        use node_api::sm::auto::{Refused, Why};
        let b64 = "b".repeat(64);
        let offer = Offer { version: "0.1.0-rc.15", sha256: &b64 };
        let with = |version: &str, sha256: &str, why| Updater {
            status: Some(UpdaterStatus {
                refused: Some(Refused { version: version.into(), sha256: sha256.into(), why }),
                ..status(Shown::Idle, 9_990)
            }),
            result: None,
        };
        // Left by hand, or installed again by hand, before the updater
        // installed it: the updater writes no file, and refuses them all.
        for why in [Why::ByHand, Why::Reinstalled] {
            assert!(refused(&with("0.1.0-rc.15", "", why), &offer), "{why:?}");
        }
        assert!(refused(&with("0.1.0-rc.15", &b64, Why::Reinstalled), &offer));
        assert!(refused(&with("0.1.0-rc.15", &b64, Why::Failed), &offer));
        // Another file of that release, or another release: not refused.
        assert!(!refused(&with("0.1.0-rc.15", &"c".repeat(64), Why::Failed), &offer));
        assert!(!refused(&with("0.1.0-rc.14", "", Why::ByHand), &offer));
        assert!(!refused(&Updater::default(), &offer));
        // The page says nothing waits, and says why.
        let kept = Kept { format: FORMAT, due: Some(due(None, "0.1.0-rc.15", &b64, 9_000, 0)), ..Kept::default() };
        let u = with("0.1.0-rc.15", "", Why::Reinstalled);
        let v = view(true, true, &kept, Some(offer), None, &u, UPDATER_FRESH, None, 10_000, 20_000, None);
        assert_eq!((v.state.as_str(), v.download_at), (AUTO_IDLE, None));
        assert_eq!(v.refused.map(|r| r.why).as_deref(), Some(node_api::status::AUTO_REINSTALLED));
    }
}
