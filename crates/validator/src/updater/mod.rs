//! The updater (`docs/releases-feed.md` section 10): `validator update
//! install-ready`, the separate, privileged run of the installed release's
//! own program that installs what the node downloaded by itself.
//!
//! The node stays unprivileged and installs nothing: it downloads and checks
//! the newest release's file for this install, as Update now does, after a
//! random wait. The system runs the updater every 15 minutes:
//!
//! | Install | Who runs it | As |
//! | --- | --- | --- |
//! | Windows (.msi) | the scheduled task `\6529 Validator\Update` ([`windows`]) | SYSTEM |
//! | Linux (.deb) | `6529-validator-update.timer` ([`linux`]) | root |
//! | Mac app | the LaunchAgent `io.6529.validator.updater` ([`macos`]) | the user |
//!
//! Each run trusts nothing the node wrote but as a pointer. It reads 6529's
//! signed list the node holds and checks its signature with the key built
//! into this program, at a sequence no lower than the one it checked before.
//! It takes the newest release the list offers this install, newer than the
//! installed one, not listed unsafe, at or above every floor. The node's
//! record must name exactly that release's file. Then it installs, only
//! when [`service_sm::auto`]'s rules say so: auto on, a safe gap (the
//! node's `restart_gap`), not refused before. At install it copies the file
//! into its own folder, checks size and SHA-256 again on the copy, and then
//! the system's signature. It watches the new release for up to ten minutes
//! and goes back if it isn't healthy. It never fetches anything.
//!
//! Its folder ([`node_api::install::updater_dir`]) holds its state, its log,
//! its copy of the file, the way back, and the two files the node reads:
//! [`node_api::install::UPDATER_STATUS_FILE`] and
//! [`node_api::install::UPDATER_RESULT_FILE`].

use crate::cli::Parsed;
use crate::common::{Fail, Res};
use node_api::install::{self, Install, Ready, UpdaterResult, UpdaterStatus, UPDATER_FORMAT};
use node_api::sm::auto::{self as sm, Candidate, Event, Facts, Gap, Installed, Sample};
use node_api::status::UpdateFile;
use node_api::DataDir;
use releases::{assess, Build, Feed, Held, Trust, Version};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long before 6529's list's deadline for the release installed (the
/// list's `deadline`, for a build below its `min_supported`) the newer
/// release is installed, on probation or not ([`deadline_opens`]).
pub const DEADLINE_LEAD_SECS: u64 = 2 * 60 * 60;

/// How much earlier than that the probation opens: two of the updater's
/// 15-minute runs.
pub const DEADLINE_OPEN_SECS: u64 = 30 * 60;

/// From when a probation stops holding a newer release back, for the list's
/// deadline `t` (Unix seconds) for the release installed: the list's own
/// term for moving off it, which a probation never holds an install past.
/// The newer release installs by [`DEADLINE_LEAD_SECS`] before `t`, and
/// the probation opens [`DEADLINE_OPEN_SECS`] before then. Nothing installs
/// from [`install::RESTART_SOON_SECS`] before a day starts until
/// [`install::VOTE_DAY_SECS`] into it (the restart gap's window around the
/// day's vote): when either time falls there, the install is by 15 minutes
/// before that window opens instead, 23:00 UTC, the probation opening at
/// 22:30. A midnight deadline opens it at 21:30 UTC the evening before.
pub fn deadline_opens(t: u64) -> u64 {
    let by = t.saturating_sub(DEADLINE_LEAD_SECS);
    let (this, next) = (by / 86_400 * 86_400, (by / 86_400 + 1) * 86_400);
    let before = |day: u64| day.saturating_sub(install::RESTART_SOON_SECS + 15 * 60);
    let by = if by + install::RESTART_SOON_SECS >= next {
        before(next)
    } else if by < this + install::VOTE_DAY_SECS + DEADLINE_OPEN_SECS {
        before(this)
    } else {
        by
    };
    by.saturating_sub(DEADLINE_OPEN_SECS)
}

#[cfg(target_os = "linux")]
pub mod linux;
// Every system's tests read the Mac's rules too; only a Mac runs them.
#[cfg(any(target_os = "macos", test))]
pub mod macos;
#[cfg(unix)]
pub mod unixfs;
#[cfg(windows)]
pub mod windows;

/// How often the watch looks at the new release.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(10);

/// The longest the log grows before it is kept as `updater.log.1`.
const MAX_LOG: u64 = 1 << 20;

/// The last list the updater verified, in its folder, for a way back.
pub const LIST_FILE: &str = "list.envelope";

/// The updater's state file in its folder.
pub const STATE_FILE: &str = "state.json";

/// The last verified list that named the installed release, kept apart
/// from [`LIST_FILE`]: a newer list that drops that release still leaves
/// it named.
pub const NAMED_LIST_FILE: &str = "list.named.envelope";

/// config.toml as it was before an install, kept in the updater's folder:
/// put back when going back to the release it was kept for, which may not
/// read keys a newer release wrote.
pub const CONFIG_KEPT: &str = "config.kept.toml";

/// [`CONFIG_KEPT`]'s record ([`ConfigKept`]), written after it.
pub const CONFIG_KEPT_RECORD: &str = "config.kept.json";

/// What [`System::put_config`] says where it can't write safely.
pub const CANT_PUT_BACK: &str = "this system can't put config.toml back safely";

/// What a copy that met a full disk says ([`copy_checked`]).
pub const DISK_FULL: &str = "this computer's disk is full";

/// The record, in the updater's folder, of each Go back the holder asked
/// through the app that this updater handled ([`install::GO_BACK_FILE`]):
/// its id (or its bytes' SHA-256), the two releases, what came of it and
/// when. Written before the way back starts. An updater of an older
/// release leaves it as it is.
pub const GO_BACK_HANDLED: &str = "go-back-handled.json";

/// How many requests [`GO_BACK_HANDLED`] keeps: the newest. Those of no
/// request (unreadable, not parsed) go first, then those refused, and
/// those that failed after an uninstall last.
const HANDLED_KEPT: usize = 32;

/// The oldest list a Go back the holder asked through the app goes back
/// with: published within two days (the machine's own way back takes any
/// list fresh enough to install from).
const ASKED_LIST_FRESH: u64 = 2 * 86_400;

/// How long a Go back the holder asked waits between two tries of the same
/// two releases, and after one that went back.
const ASKED_AGAIN: u64 = 86_400;

/// How long a Go back asked through the app that a run left under way (cut
/// short, or for Windows to finish at a restart) is settled by the release
/// installed. Later, another release's install says nothing of it.
const ASKED_OPEN: u64 = 2 * 86_400;

/// [`Handled`]'s outcomes. [`FAILED`]: it failed after the program changed
/// (the newer release was uninstalled), and the updater doesn't try that
/// pair again. [`UNCHANGED`]: it failed before anything changed, and may
/// be asked again a day later. [`ENDED`]: left under way for longer than
/// [`ASKED_OPEN`].
const WENT_BACK: &str = "went back";
const GOING_BACK: &str = "going back";
const RESTART: &str = "restart";
const FAILED: &str = "failed";
const UNCHANGED: &str = "failed, nothing changed";
const REFUSED: &str = "refused";
const ENDED: &str = "ended";

/// [`GO_BACK_HANDLED`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Handled {
    #[serde(default)]
    requests: Vec<HandledOne>,
}

/// One request in [`Handled`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct HandledOne {
    key: String,
    from: String,
    to: String,
    outcome: String,
    at: u64,
    /// The program before the way back ([`program_now`]): another file
    /// after it means the way back changed the computer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    program: Option<String>,
    /// config.toml went back as `to` left it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    settings: bool,
}

impl HandledOne {
    /// A request it could read (its id), not a file of no request.
    fn real(&self) -> bool {
        !self.from.is_empty()
    }

    /// Left under way by a run: cut short, or for Windows' restart.
    fn open(&self) -> bool {
        [GOING_BACK, RESTART].contains(&self.outcome.as_str())
    }
}

impl Handled {
    fn seen(&self, key: &str) -> bool {
        self.requests.iter().any(|r| r.key == key)
    }

    fn add(&mut self, one: HandledOne) {
        self.requests.push(one);
        // The newest stays; of the rest, a file of no request goes first,
        // then a refusal, then the oldest, and a pair that failed for good
        // or a way back under way only after every other.
        while self.requests.len() > HANDLED_KEPT {
            let rank = |r: &HandledOne| match r.outcome.as_str() {
                _ if !r.real() => 0,
                REFUSED => 1,
                FAILED | GOING_BACK | RESTART => 3,
                _ => 2,
            };
            let last = self.requests.len() - 1;
            let at = (0..last).min_by_key(|&i| (rank(&self.requests[i]), i)).unwrap_or(0);
            self.requests.remove(at);
        }
    }

    fn set_outcome(&mut self, key: &str, outcome: &str) {
        if let Some(r) = self.requests.iter_mut().rev().find(|r| r.key == key) {
            r.outcome = outcome.into();
        }
    }

    /// Why going back from `from` to `to` isn't asked of the updater again
    /// now, if so, and the page's line: while Windows finishes it at its
    /// restart, not until then; once it failed after the newer release was
    /// uninstalled, never by itself (the steps by hand); once done, or
    /// failed with nothing changed, not within a day (when it opens again).
    fn pair_blocks(&self, from: &str, to: &str, now: u64) -> Option<AskedWait> {
        let pair = || self.requests.iter().filter(|r| r.from == from && r.to == to);
        if pair().any(|r| r.outcome == RESTART) {
            return Some(AskedWait {
                why: format!("Windows finishes going back from {from} to {to} at its next restart"),
                opens: format!("Restart Windows to finish going back to {to}."),
            });
        }
        if pair().any(|r| r.outcome == FAILED) {
            return Some(AskedWait {
                why: format!("going back from {from} to {to} failed before, and the updater doesn't try it again"),
                opens: asked_back_by_hand_line(to, from),
            });
        }
        let lately = |outcomes: &[&str]| {
            pair()
                .filter(|r| outcomes.contains(&r.outcome.as_str()) && r.at.saturating_add(ASKED_AGAIN) > now)
                .map(|r| r.at.saturating_add(ASKED_AGAIN))
                .max()
        };
        let (done, unchanged) = (lately(&[WENT_BACK, GOING_BACK, RESTART]), lately(&[UNCHANGED]));
        let why = match (done, unchanged) {
            (Some(_), _) => format!("going back from {from} to {to} was done within the last day"),
            (None, Some(_)) => format!("going back from {from} to {to} didn't work within the last day"),
            (None, None) => return None,
        };
        let opens = done.max(unchanged).unwrap_or(now);
        Some(AskedWait { why, opens: format!("Go back opens again by about {}.", when_utc(opens)) })
    }

    fn bytes(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).unwrap_or_default()
    }
}

/// [`GO_BACK_HANDLED`] in `own`; an unreadable one counts as empty, and the
/// request ids in the node's file are new each time.
fn read_handled(own: &Path) -> Handled {
    std::fs::read(own.join(GO_BACK_HANDLED)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Why the updater doesn't take the holder's Go back now
/// ([`Updater::asked_now`]): in the log's and the result's words, and the
/// page's line that says when Go back opens, or how to go back by hand.
#[derive(Debug)]
struct AskedWait {
    why: String,
    opens: String,
}

/// `t` (Unix seconds, rounded up to the minute) as the page says a time to
/// the day: "14:05 UTC on 24 November".
pub fn when_utc(t: u64) -> String {
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    // YYYY-MM-DDTHH:MM:SSZ.
    let s = releases::time::format_utc(t.saturating_add(59) / 60 * 60);
    let number = |r: std::ops::Range<usize>| s.get(r).and_then(|n| n.parse::<usize>().ok()).unwrap_or(0);
    let month = MONTHS.get(number(5..7).wrapping_sub(1)).copied().unwrap_or("");
    format!("{} UTC on {} {month}", s.get(11..16).unwrap_or(""), number(8..10))
}

/// `why` as the middle of a sentence, as the machine's lines cut a reason
/// (`service_sm::auto`): its first line, without a full stop, its first
/// letter lower case unless the word is a name, and at most 150 characters,
/// ending at a whole word with an ellipsis.
fn reason(why: &str) -> String {
    let first = why.lines().next().unwrap_or("").trim();
    let s = if first.chars().count() > 150 {
        let cut: String = first.chars().take(150).collect();
        let whole = first.chars().nth(150).is_some_and(char::is_whitespace);
        let words = if whole { cut.as_str() } else { cut.rfind(' ').map_or(cut.as_str(), |i| &cut[..i]) };
        format!("{}\u{2026}", words.trim_end_matches(|c: char| c.is_ascii_punctuation() || c.is_whitespace()))
    } else {
        first.trim_end_matches('.').to_string()
    };
    const NAMES: [&str; 5] = ["Windows", "Tor", "Linux", "Burn", "SHA-256"];
    let mut c = s.chars();
    match (c.next(), c.next()) {
        _ if NAMES.iter().any(|n| s.starts_with(n)) => s,
        (Some(a), Some(b)) if a.is_uppercase() && !b.is_uppercase() => {
            format!("{}{}", a.to_lowercase(), &s[a.len_utf8()..])
        }
        _ => s,
    }
}

/// A line with a reason cut short: no full stop after its ellipsis.
fn sentence(line: String) -> String {
    line.replace("\u{2026}. ", "\u{2026} ").replace("\u{2026}.", "\u{2026}")
}

/// The line after the holder's Go back, asked through the app
/// ([`install::GO_BACK_FILE`]), went back from `leaving` to `to`.
pub fn asked_back_line(to: &str, leaving: &str) -> String {
    format!("You asked to go back, and this validator went back from {leaving} to {to}.")
}

/// The line when Windows finishes that Go back after its next restart.
pub fn asked_back_restart_line(to: &str, leaving: &str) -> String {
    format!("You asked to go back from {leaving} to {to}. Restart Windows to finish.")
}

/// The line when that Go back didn't go back, and `leaving` still runs:
/// `why` cut as the machine's lines cut a reason.
pub fn asked_back_failed_line(to: &str, leaving: &str, why: &str) -> String {
    sentence(format!(
        "You asked to go back from {leaving} to {to}, and it didn't work: {}. {leaving} still runs.",
        reason(why)
    ))
}

/// The line when the updater didn't take that Go back: `why` cut so.
pub fn asked_back_refused_line(to: &str, why: &str) -> String {
    sentence(format!("You asked to go back to {to}, and the updater didn't: {}.", reason(why)))
}

/// How to go back by hand from `leaving` to `to`: automatic updates off
/// first, named as the page names the switch, as the uninstall clears what
/// they knew of `leaving`; the installer of `to` copied out of the
/// updater's folder, which only administrators may open and an uninstall
/// removes (6529.io/validator has it too).
fn by_hand_steps(to: &str, leaving: &str) -> String {
    format!(
        "turn off Settings › About › Install updates automatically first, or they install {leaving} again. Then \
         copy {to}'s Setup.exe from {} as administrator (6529.io/validator has it too), uninstall {leaving}, and \
         run the copy.",
        sm::KEPT_BACK
    )
}

/// The page's line when going back needs the holder ([`by_hand_steps`]).
pub fn asked_back_by_hand_line(to: &str, leaving: &str) -> String {
    format!("To go back, {}", by_hand_steps(to, leaving))
}

/// The result when the updater can't go back to `to` itself: it holds no
/// usable installer of `leaving` ([`sm::NO_INSTALLER_KEPT`]), and the steps
/// by hand.
pub fn asked_back_cant_line(to: &str, leaving: &str) -> String {
    format!("You asked to go back to {to}, and the updater can't: {}", by_hand_steps(to, leaving))
}

/// The updater's line while a full disk keeps the install from going on:
/// for an hour after it was met, then the install is tried again.
pub const DISK_FULL_LINE: &str =
    "This computer's disk is full, so updates can't install by themselves. Free some space. The updater tries \
     again within an hour.";

/// How long [`DISK_FULL_LINE`] shows before the install is tried again.
const DISK_FULL_WAIT: u64 = 60 * 60;

/// Whether `e` is a full disk.
pub fn disk_full(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::StorageFull
        || match e.raw_os_error() {
            #[cfg(unix)]
            Some(n) => n == libc::ENOSPC,
            #[cfg(windows)]
            Some(n) => n == 112 || n == 39,
            #[cfg(not(any(unix, windows)))]
            Some(_) => false,
            None => false,
        }
}

/// The largest config.toml kept.
const CONFIG_MAX: u64 = 1 << 20;

/// config.toml to put back on a way back: the copy kept before the install
/// with its owner, and the file as it is now, written back when the way
/// back fails and the newer release is still the one installed.
struct ConfigBack {
    kept: Vec<u8>,
    owner: Option<(u32, u32, u32)>,
    now: Option<Vec<u8>>,
}

/// [`CONFIG_KEPT_RECORD`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigKept {
    /// The release it was kept for: the one installed before.
    pub version: String,
    /// Its owner and mode ([`System::file_owner`]).
    #[serde(default)]
    pub owner: Option<(u32, u32, u32)>,
}

/// What differs between systems: who may install, how, and how it goes
/// back. The shell ([`run_here`]) does the rest the same way everywhere.
pub trait System {
    /// This install.
    fn install(&self) -> Install;

    /// The installed release's validator program, whose `release.json`
    /// beside it names the release installed now.
    fn installed_program(&self) -> PathBuf;

    /// The updater's folder, made with its permissions when missing:
    /// only SYSTEM, administrators or root may change it.
    ///
    /// # Errors
    ///
    /// Why it can't be made or used (not run with the rights it needs).
    fn own_dir(&self) -> Result<PathBuf, String>;

    /// The file whose lock keeps one run at a time, in the updater's folder
    /// `own`. On Windows it is in the kept folder, which only SYSTEM and the
    /// administrators may open, so no other account can hold the lock.
    fn lock_file(&self, own: &Path) -> PathBuf {
        own.join("lock")
    }

    /// `Some(line)` when this computer can't install by itself: one plain
    /// line saying what to do (a Mac account that can't replace the app).
    fn blocked(&self) -> Option<String>;

    /// Whether going back left the package install unfinished, the line
    /// [`System::blocked`] gave said how to finish it, and it is finished
    /// now: the program was installed again as that line said, not by hand
    /// (Linux: dpkg -i of the release gone back to).
    fn finished_as_told(&self) -> bool {
        false
    }

    /// The state has kept [`System::finished_as_told`]: it is not said
    /// again.
    fn forget_finished(&self) {}

    /// The release the last way back went to, and a sentence it left for
    /// the result line of that way back, read once (Linux: only the files
    /// went back, and dpkg's record still lists the newer release).
    fn take_back_note(&self) -> Option<(String, String)> {
        None
    }

    /// Takes the updater off this computer, so it never runs again: the
    /// release installed is older than the first that had it
    /// ([`crate::update::FIRST_AUTO`]), a Go back by hand whose installer
    /// doesn't know the updater. Its schedule goes (Windows' task, Linux's
    /// timer, the Mac's agent). Lines for the log, saying what went and
    /// what stays.
    fn remove_self(&self) -> Vec<String> {
        vec!["nothing on this system runs the updater by itself".into()]
    }

    /// At the start of each run: the validator's own service started when
    /// the holder means it to run and nothing runs it. The Mac's
    /// LaunchAgent, which otherwise only the app or a login loads again
    /// (`macos::keep_step`); elsewhere the system starts its service. The
    /// log's line when it did something.
    fn keep_validator(&self, _data: &DataDir) -> Option<String> {
        None
    }

    /// Whether the validator's service runs without its page on this
    /// computer by its own command line (`--no-ui`), where the system can
    /// read it cheaply ([`page_elsewhere`] reads config.toml and
    /// `run/api.json`).
    fn service_without_page(&self) -> bool {
        false
    }

    /// The system's check of the updater's own copy of the file, after its
    /// size and SHA-256 matched the list: Authenticode by 6529 Collection
    /// LLC on Windows; nothing more on Linux (as with apt by hand); on a Mac,
    /// the app's own checks run in [`System::install_file`].
    ///
    /// # Errors
    ///
    /// Why the file isn't 6529's, in plain words.
    fn check_release(&self, copy: &Path, release: &str) -> Result<(), String>;

    /// Before `from` is replaced: keeps the way back to it.
    ///
    /// # Errors
    ///
    /// Why there is none. The system and the release's rules decide
    /// whether this install can go ahead without it.
    fn keep_way_back(&self, ctx: &Ctx<'_>, from: &str) -> Result<(), String>;

    /// Runs the installer of the checked `copy` (release `to` over `from`)
    /// and waits for it.
    fn install_file(&self, ctx: &Ctx<'_>, copy: &Path, from: &str, to: &str) -> Installed;

    /// Goes back to `to`, the release kept by [`System::keep_way_back`], and
    /// waits.
    ///
    /// # Errors
    ///
    /// Why it couldn't.
    fn roll_back(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String>;

    /// Whether every install needs a way back kept here. Linux needs the
    /// copy even when going back after a successful upgrade isn't allowed.
    /// Windows' first update may go on without one (its way back is a
    /// download), and the Mac's swap keeps the old app itself.
    fn needs_way_back(&self) -> bool {
        false
    }

    /// Takes the system's lock on installs, held across keeping the way
    /// back, the installer and a way back, so no other install runs
    /// between them (dpkg's front end lock on Linux). `wait`: wait for it
    /// a while (a way back), else return at once.
    ///
    /// # Errors
    ///
    /// Another install holds it: why, in plain words.
    fn lock_installs(&self, _log: &Log, _wait: bool) -> Result<(), String> {
        Ok(())
    }

    /// Lets go of the lock [`System::lock_installs`] took.
    fn unlock_installs(&self) {}

    /// Under the run's lock, before anything else: finishes what a run cut
    /// short left half done and the machine can't see (Windows: a way back
    /// across a version drop cut short after its uninstall, which leaves no
    /// release installed to name).
    fn finish_cut_short(&self, _own: &Path, _data: &DataDir, _log: &Log, _trust: Trust<'_>) {}

    /// Why this system doesn't go back as the holder asked through the app
    /// ([`install::GO_BACK_FILE`]), if so: only Windows does, from version
    /// 1803, which opens the node's files without following a link.
    fn asked_back_refusal(&self) -> Option<String> {
        Some("only the updater on Windows goes back this way".into())
    }

    /// When the program installed now was put in place (Unix seconds), if
    /// the system can say: a Go back asked before then was asked over
    /// another install. Windows reads its file's NTFS change time when
    /// later than its creation time, which a later change to the file (its
    /// permissions too) moves: the request is then refused, saying when,
    /// and the holder asks again.
    fn installed_since(&self) -> Option<u64> {
        None
    }

    /// The release just before `installed` this system can go back to
    /// across a version drop when the holder asks
    /// ([`install::UpdaterStatus::back_ready`]), if any: Windows, holding
    /// both installers as `ctx`'s list names them.
    fn back_ready(&self, _ctx: &Ctx<'_>, _installed: &str) -> Option<String> {
        None
    }

    /// The owner and mode of the node's open file `f`, as
    /// [`System::put_config`] gives them back (`(uid, gid, mode)` on Unix).
    fn file_owner(&self, _f: &std::fs::File) -> Option<(u32, u32, u32)> {
        None
    }

    /// Writes `bytes` as config.toml in the node's data folder `data`,
    /// never through a link, with `owner` ([`System::file_owner`]) when
    /// given, whole (a file beside it, then a rename).
    ///
    /// # Errors
    ///
    /// Why not; [`CANT_PUT_BACK`] where this system can't do it safely, and
    /// going back then waits for a release that reads the settings.
    fn put_config(&self, _data: &Path, _bytes: &[u8], _owner: Option<(u32, u32, u32)>) -> Result<(), String> {
        Err(CANT_PUT_BACK.into())
    }

    /// Whether [`System::put_config`] can put config.toml back here.
    fn puts_config(&self) -> bool {
        false
    }

    /// Why going back to `to` would change nothing, known before
    /// config.toml is put back: Windows, across a version drop, without a
    /// usable installer of the release installed
    /// ([`sm::NO_INSTALLER_KEPT`]). None by default.
    fn go_back_refusal(&self, _ctx: &Ctx<'_>, _to: &str) -> Option<String> {
        None
    }

    /// [`System::roll_back`] with config.toml's kept bytes and owner to put
    /// back on the way. By default written before the way back, and again
    /// after it when the release that was left wrote it meanwhile; a
    /// system that stops the validator itself writes it between its stop
    /// and its start.
    ///
    /// # Errors
    ///
    /// As [`System::roll_back`].
    fn roll_back_config(&self, ctx: &Ctx<'_>, to: &str, config: ConfigWrite<'_>) -> Result<(), String> {
        // Known to change nothing: config.toml stays as it is too.
        if let Some(why) = self.go_back_refusal(ctx, to) {
            return Err(why);
        }
        if let Some((bytes, owner)) = config {
            if !ctx.still_installed("putting config.toml back") {
                return Err(sm::BY_HAND.into());
            }
            self.put_config(ctx.data.root(), bytes, owner)?;
        }
        let r = self.roll_back(ctx, to);
        if let (Ok(()), Some((bytes, owner))) = (&r, config) {
            let now = read_node_file(ctx.data.root(), &ctx.data.config(), CONFIG_MAX).ok();
            if now.as_deref() != Some(bytes) && ctx.still_installed("putting config.toml back once more") {
                ctx.log.line("config.toml changed again while going back: put back once more");
                self.put_config(ctx.data.root(), bytes, owner)?;
            }
        }
        r
    }

    /// Whether the holder stopped the validator through the system, not
    /// with Stop (`systemctl stop` on Linux): on probation, its silence
    /// then says nothing.
    fn stopped_by_holder(&self) -> bool {
        false
    }

    /// Whether the validator stays stopped as it was before this install,
    /// with no Stop on file: it didn't run when the way back was kept, and
    /// the system's scripts left it so (Linux: a unit an administrator
    /// keeps disabled and starts by hand, not started yet since the
    /// computer started). Then there is nothing to watch or check, as
    /// with the holder's Stop.
    fn left_stopped(&self) -> bool {
        false
    }
}

/// The clock, the wait between looks, and the node, so a test runs the
/// whole updater without either.
pub trait Env {
    /// Unix seconds.
    fn now(&self) -> u64;
    /// Seconds on a clock that never goes back (not the wall's): times
    /// within a run are measured on it, so a clock set back can't stretch
    /// the watch.
    fn mono(&self) -> u64;
    /// Waits between two looks at the new release.
    fn pause(&self);
    /// What the node's status says, when it answers within a few seconds.
    fn status(&self, data: &DataDir) -> Option<Probe>;
    /// The run `run/api.json` names ([`run_mark`]).
    fn run(&self, data: &DataDir) -> Option<String>;
    /// When the computer last started (Unix seconds), as the system says
    /// ([`boot_time`]); 0 when it can't.
    fn boot(&self) -> u64 {
        0
    }
}

/// When the computer last started (Unix seconds): Windows' time since it
/// started taken from the clock's now; Linux's `btime`; 0 elsewhere.
pub fn boot_time() -> u64 {
    #[cfg(windows)]
    {
        // SAFETY: GetTickCount64 has no preconditions and can't fail.
        #[allow(unsafe_code)]
        let up = unsafe { windows_sys::Win32::System::SystemInformation::GetTickCount64() } / 1000;
        return wall_now().saturating_sub(up);
    }
    #[cfg(target_os = "linux")]
    {
        return std::fs::read_to_string("/proc/stat")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("btime ")?.trim().parse().ok()))
            .unwrap_or(0);
    }
    #[allow(unreachable_code)]
    0
}

/// The real clock and node.
pub struct Real;

impl Env for Real {
    fn now(&self) -> u64 {
        wall_now()
    }
    fn mono(&self) -> u64 {
        static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        START.get_or_init(std::time::Instant::now).elapsed().as_secs()
    }
    fn pause(&self) {
        std::thread::sleep(SAMPLE_EVERY);
    }
    fn status(&self, data: &DataDir) -> Option<Probe> {
        node_probe(data)
    }
    fn run(&self, data: &DataDir) -> Option<String> {
        run_mark(data)
    }
    fn boot(&self) -> u64 {
        boot_time()
    }
}

/// What a system's step may read.
pub struct Ctx<'a> {
    /// The node's data folder (Windows' way back reads the node's download
    /// in it; the Linux system needs nothing of it).
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    pub data: &'a DataDir,
    /// The updater's folder.
    pub own: &'a Path,
    /// The signed list, verified this run.
    // Only Windows' way back reads it.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub feed: &'a Feed,
    /// The updater's log.
    pub log: &'a Log,
    /// Whether the program installed is still a release this run expects
    /// (by software ID): false once the holder installed another by hand.
    /// Asked right before each installer runs, every try, and before
    /// config.toml is put back.
    pub still: &'a dyn Fn() -> bool,
    /// Check the release again after a wait, just before each launch.
    pub check_launch: &'a dyn Fn(&str) -> Result<(), String>,
}

impl Ctx<'_> {
    /// [`Ctx::still`], with the log's line when not: `what` doesn't run.
    pub fn still_installed(&self, what: &str) -> bool {
        let still = (self.still)();
        if !still {
            self.log.line(&format!("{}: {what} doesn't run", sm::BY_HAND));
        }
        still
    }

    /// This install's file of `version`, as the list gives it.
    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn listed_file(&self, install: Install, version: &str) -> Option<UpdateFile> {
        listed_file(self.feed, install, version)
    }

    /// Linux and macOS restore a saved program. Match both the
    /// executable hash in its manifest and the
    /// manifest's hash in the signed list before allowing the exception.
    #[cfg(any(test, target_os = "linux", target_os = "macos"))]
    fn check_repair_program(&self, version: &str, program: &Path) -> Result<(), String> {
        if !first_release_repair(releases::assess::FIRST_ENFORCING_RELEASE, version) {
            return Ok(());
        }
        let (id, kind) = crate::software::software_id_of(program, crate::software::target(), "");
        if kind == crate::software::Kind::Release
            && self.feed.releases.iter().any(|r| r.version == version && r.software_id() == Some(id))
        {
            Ok(())
        } else {
            Err(format!("the saved program doesn't match the signed record of {version}"))
        }
    }
}

pub(crate) fn listed_file(feed: &Feed, install: Install, version: &str) -> Option<UpdateFile> {
    let r = feed.releases.iter().find(|r| r.version == version)?;
    let files: Vec<UpdateFile> =
        r.files.iter().map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() }).collect();
    install.pick(&files).cloned()
}

/// The single transition whose earlier release cannot normally go back in place.
/// Matching the numbers alone never authorizes a repair.
pub(super) fn first_release_repair(from: &str, to: &str) -> bool {
    from == releases::assess::FIRST_ENFORCING_RELEASE && from == "0.31.13" && to == "0.31.12"
}

fn build_refusal(to: &str) -> String {
    format!("this build requires both release signatures and refuses {to}")
}

/// For a repair only. Keep all eligibility checks apart from the first release's
/// signature boundary. The release being put back must be named and adjacent.
fn repair_allowed(feed: &Feed, from: &str, to: &str, day: u32) -> bool {
    first_release_repair(from, to)
        && releases::may_install(feed, to)
        && releases::meets_chain_floor(to, day)
        && feed.releases.iter().any(|r| r.version == to)
        && !between(feed, to, from)
}

// The original Windows list identifies files. The latest verified list
// can veto either installer even after the node and updater both stop.
const RECOVERY_POLICY: &str = "recovery-policy.envelope";

/// A newer verified list can arrive during an installer wait. Keep the
/// original snapshot for file identity even when the newer list is compact.
fn newer_policy(
    data: &DataDir,
    own: &Path,
    snapshot: &Feed,
    trust: Trust<'_>,
    now: u64,
    remember: bool,
) -> Result<Option<Feed>, String> {
    let node =
        read_node_file(data.root(), &data.update().join(crate::update::HELD_FILE), 256 * 1024).ok().and_then(|bytes| {
            let (json, sig) = releases::envelope::decode(&bytes).ok()?;
            Held::verify_at(json, sig, trust, now).ok()
        });
    let saved = own.join(RECOVERY_POLICY);
    let prior = if remember && saved.try_exists().map_err(|e| io_words(&e))? {
        Some(cached_list(&saved, trust, now).ok_or("The saved recovery list could not be verified.")?)
    } else {
        None
    };
    let recorded = prior.as_ref().map(|h| h.feed.sequence);
    let local = cached_list(&own.join(LIST_FILE), trust, now);
    let mut newer: Option<Held> = None;
    for list in [prior, local, node].into_iter().flatten() {
        let current = newer.as_ref().map_or(snapshot, |h| &h.feed);
        if list.feed.sequence == current.sequence && list.feed != *current {
            return Err("The signed lists disagree. The installer cannot run.".into());
        }
        if list.feed.sequence > current.sequence {
            newer = Some(list);
        }
    }
    if let Some(list) = newer {
        if remember && recorded != Some(list.feed.sequence) {
            write_whole(own, RECOVERY_POLICY, &list.envelope())
                .map_err(|e| format!("The recovery list could not be saved ({})", io_words(&e)))?;
        }
        return Ok(Some(list.feed));
    }
    Ok(None)
}

#[derive(Clone, Copy)]
enum Launch<'a> {
    Install,
    GoBack(&'a str),
    Restore,
    FinishFirst,
}

fn check_launch(
    data: &DataDir,
    own: &Path,
    snapshot: &Feed,
    trust: Trust<'_>,
    now: u64,
    version: &str,
    launch: Launch<'_>,
) -> Result<(), String> {
    let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
    if !releases::meets_chain_floor(version, day) {
        return Err(format!(
            "{version} no longer follows the chain. Use the current installer from 6529.io/validator."
        ));
    }
    let newer = newer_policy(data, own, snapshot, trust, now, false)?;
    let policy = newer.as_ref().unwrap_or(snapshot);
    let fresh = releases::assess::fresh_for_install(policy, now);
    let allowed = match launch {
        // A changed offer needs a fresh check of its file and the holder's settings.
        Launch::Install => {
            fresh
                && newer.is_none()
                && snapshot.releases.iter().any(|r| r.version == version)
                && trust.allows_release(version)
                && releases::may_install(snapshot, version)
        }
        // A failed install can have skipped releases. Restoring the exact
        // program that was in use is not a request to roll back one step.
        Launch::Restore => {
            let id = |f: &Feed| f.releases.iter().find(|r| r.version == version).and_then(|r| r.software_id());
            fresh
                && trust.allows_release(version)
                && releases::may_install(snapshot, version)
                && releases::may_install(policy, version)
                && id(snapshot).is_some()
                && id(snapshot) == id(policy)
        }
        Launch::GoBack(from) => {
            let id = |f: &Feed| f.releases.iter().find(|r| r.version == version).and_then(|r| r.software_id());
            let permitted = |f: &Feed| {
                (fresh
                    && trust.allows_release(version)
                    && releases::may_go_back(f, version, from, day, true)
                    && !between(f, version, from))
                    || repair_allowed(f, from, version, day)
            };
            permitted(snapshot) && permitted(policy) && id(snapshot).is_some() && id(snapshot) == id(policy)
        }
        // Only an interrupted first dual-signature installation can reach this path.
        Launch::FinishFirst => {
            version == releases::assess::FIRST_ENFORCING_RELEASE
                && trust.allows_release(version)
                && newer.is_none()
                && releases::may_install(snapshot, version)
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(format!("The release list changed or no longer allows {version}. Check for updates again."))
    }
}

fn no_launch(_: &str) -> Result<(), String> {
    Err("The updater is checking the installer. It cannot run yet.".into())
}

/// The signed snapshot identifies both installers after a Windows
/// uninstall. A newer list can rule out either one, never replace it.
#[cfg(any(windows, test))]
struct RecoveryChoices {
    previous: bool,
    removed: bool,
}

#[cfg(any(windows, test))]
fn recovery_choices(ctx: &Ctx<'_>, trust: Trust<'_>, to: &str, removed: &str, now: u64) -> RecoveryChoices {
    let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
    let newer = match newer_policy(ctx.data, ctx.own, ctx.feed, trust, now, true) {
        Ok(list) => list,
        Err(why) => {
            ctx.log.line(&why);
            return RecoveryChoices { previous: false, removed: false };
        }
    };
    let allowed = |feed: &Feed| {
        (trust.allows_release(to) && releases::may_go_back(feed, to, removed, day, true) && !between(feed, to, removed))
            || repair_allowed(feed, removed, to, day)
    };
    let mut choices = RecoveryChoices {
        previous: allowed(ctx.feed),
        removed: trust.allows_release(removed)
            && releases::meets_chain_floor(removed, day)
            && releases::may_install(ctx.feed, removed),
    };
    if let Some(policy) = newer {
        let same = |version: &str| {
            let Some(entry) = policy.releases.iter().find(|r| r.version == version) else { return false };
            let Some(id) = ctx.feed.releases.iter().find(|r| r.version == version).and_then(|r| r.software_id()) else {
                return false;
            };
            // A compact list retains the software ID. The original
            // installer must still pass every check against the snapshot.
            let compact = entry.files.len() == 1 && entry.files[0].name == "SHA256SUMS";
            entry.software_id() == Some(id)
                && (compact
                    || listed_file(&policy, Install::Windows, version) == ctx.listed_file(Install::Windows, version))
        };
        choices.previous &= allowed(&policy) && same(to);
        choices.removed &= releases::may_install(&policy, removed) && same(removed);
    }
    choices
}

/// The protected updater journal from 0.31.12 names both releases and
/// the new file's hash. Freeze both file records from its own verified
/// list before a later check can replace that list. A later list may
/// revoke a release, never substitute another file of the same version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum FirstRepair {
    Closed,
    Ready { prior_id: String, prior: UpdateFile, next_id: String, next: UpdateFile },
}

impl FirstRepair {
    fn recorded(feed: &Feed, install: Install, old: &str, new: &str, digest: &str) -> Option<Self> {
        let id = |v: &str| feed.releases.iter().find(|r| r.version == v).map(|r| r.software_id.clone());
        let next = listed_file(feed, install, new)?;
        if !first_release_repair(new, old) || next.sha256 != digest {
            return None;
        }
        Some(Self::Ready { prior_id: id(old)?, prior: listed_file(feed, install, old)?, next_id: id(new)?, next })
    }
}

/// [`Updater::installed_other`], of `sys`'s program: what a [`Ctx`]'s check
/// asks again right before each installer runs.
fn installed_other(sys: &dyn System, feed: &Feed, versions: &[&str]) -> bool {
    let (id, kind) = crate::software::software_id_of(&sys.installed_program(), crate::software::target(), "");
    if kind != crate::software::Kind::Release {
        return false;
    }
    let ids: Vec<&str> = versions
        .iter()
        .filter_map(|v| feed.releases.iter().find(|r| r.version == *v).map(|r| r.software_id.as_str()))
        .collect();
    let here = format!("0x{}", releases::hex(&id));
    ids.len() == versions.len() && !ids.iter().any(|i| i.eq_ignore_ascii_case(&here))
}

/// The updater's log: `updater.log` in its folder, and standard output (the
/// task's history, systemd's journal, launchd's).
pub struct Log {
    path: Option<PathBuf>,
}

impl Log {
    /// A log in `dir`, or on standard output only.
    pub fn new(dir: Option<&Path>) -> Log {
        Log { path: dir.map(|d| d.join("updater.log")) }
    }

    /// One line.
    pub fn line(&self, line: &str) {
        let stamp = utc(wall_now());
        println!("{stamp} {line}");
        let Some(path) = &self.path else { return };
        if std::fs::metadata(path).is_ok_and(|m| m.len() > MAX_LOG) {
            let _ = std::fs::rename(path, path.with_extension("log.1"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "{stamp} {line}");
        }
    }
}

fn wall_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// `2026-11-09 14:03:07Z`.
fn utc(t: u64) -> String {
    let (days, s) = (t / 86_400, t % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z", s / 3600, s % 3600 / 60, s % 60)
}

/// A file's owner and mode where the system has them: `(uid, gid, mode)`.
pub type Owner = (u32, u32, u32);

/// config.toml's kept bytes and owner, to put back on a way back.
pub type ConfigWrite<'a> = Option<(&'a [u8], Option<Owner>)>;

/// What the updater keeps in [`STATE_FILE`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kept {
    /// The machine's state.
    pub machine: sm::State,
    /// The highest sequence of a list the updater verified: a lower one is
    /// refused, so the node can't hand it an older list.
    pub floor: u64,
    /// Runs in a row that couldn't name the installed release while
    /// something was under way ([`MAX_UNNAMED_RUNS`]).
    #[serde(default)]
    pub unnamed_runs: u32,
    /// The way back put config.toml back as it was before this release was
    /// installed: its result line says so.
    #[serde(default)]
    pub settings_back: Option<String>,
    /// When an install last met a full disk ([`DISK_FULL_LINE`]).
    #[serde(default)]
    pub disk_full_at: Option<u64>,
    /// Present only while repairing the first release that requires both signatures.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_repair: Option<FirstRepair>,
}

/// After this many runs in a row that can't name the installed release (a
/// day), what was under way ends, and the updater starts again from idle.
pub const MAX_UNNAMED_RUNS: u32 = 96;

/// The release to install and its file, as checked this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    /// The release.
    pub version: String,
    /// Its file, as the list gives it.
    pub file: UpdateFile,
    /// The node's checked copy (`run/update/<name>`).
    pub src: PathBuf,
    /// No release in the list lies between the installed one and this one:
    /// going back to the installed one can't cross a change of records.
    pub back: sm::Back,
}

/// Why nothing is offered to install, for the log, and for the status
/// when the node can't see it ([`Nothing::skipped`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Nothing {
    /// The installed release isn't one the list names.
    Unlisted,
    /// Nothing newer, or not allowed.
    NotNewer,
    /// The newest release is refused by the list (unsafe, below a floor):
    /// the holder's line saying why.
    NotAllowed(String),
    /// The list is older than [`LIST_FRESH_DAYS`]: nothing installs until
    /// a newer one comes, which can take more than a run.
    StaleList,
    /// The node hasn't downloaded it yet, or its record names another file.
    NotDownloaded(String),
}

/// The status's line when the release installed isn't one 6529's list
/// names ([`Nothing::Unlisted`]).
pub const UNLISTED_LINE: &str = "6529's release list doesn't name the release installed here, so updates don't \
                                 install by themselves. Install each one from the Update page.";

/// The status's line when config.toml can't be opened or isn't valid: the
/// updater takes the switch from it, so nothing installs, and a validator
/// started on a file that isn't valid doesn't start either.
pub const CONFIG_UNREAD_LINE: &str = "The automatic updater can't open this validator's settings file \
                                      (config.toml), or it isn't valid, so updates don't install by themselves. Fix \
                                      the file: if it isn't valid, the validator won't start with it either.";

impl Nothing {
    /// What the status says of it (`UpdaterStatus::skipped`), when the node
    /// can't see it for itself: the release installed isn't listed, or the
    /// newest one may not install here. Nothing newer, a list too old (its
    /// own blocked line) or a download not there yet say nothing.
    pub fn skipped(&self) -> Option<String> {
        match self {
            Nothing::Unlisted => Some(UNLISTED_LINE.into()),
            Nothing::NotAllowed(line) => Some(line.clone()),
            Nothing::NotNewer | Nothing::StaleList | Nothing::NotDownloaded(_) => None,
        }
    }
}

/// What the list and the node's record offer to install: the shell's
/// checks before a release becomes a [`Candidate`]. `installed_id` is the
/// software ID of the installed program, `now` the local time in Unix seconds.
/// The chain's floors apply on every network: the network is the node's
/// word (its config.toml), which the updater doesn't take, and a test
/// network's releases are newer than every floor anyway.
///
/// # Errors
///
/// Why nothing is offered.
pub fn offered(
    feed: &Feed,
    install: Install,
    installed_id: Option<[u8; 32]>,
    now: u64,
    ready: Option<&Ready>,
    run_update: &Path,
) -> Result<(String, Plan), Nothing> {
    let a = assess(feed, &Build { software_id: installed_id, version: node_api::RELEASE });
    if !a.listed {
        return Err(Nothing::Unlisted);
    }
    let latest = a.latest.filter(|_| a.newer).ok_or(Nothing::NotNewer)?;
    let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
    if !releases::assess::fresh_for_install(feed, now) {
        return Err(Nothing::StaleList);
    }
    let l = &latest.version;
    let v = Version::parse(l).map_err(|_| {
        Nothing::NotAllowed(format!(
            "The version of {l} in 6529's list can't be read, so it doesn't install by itself."
        ))
    })?;
    let cur = Version::parse(&a.current).map_err(|_| {
        Nothing::NotAllowed("This release's version can't be read, so updates don't install by themselves.".into())
    })?;
    if v <= cur {
        return Err(Nothing::NotNewer);
    }
    if feed.unsafe_versions.iter().any(|u| u.version == *l || Version::parse(&u.version).is_ok_and(|x| x == v)) {
        return Err(Nothing::NotAllowed(format!("{l} is listed as unsafe, so it doesn't install by itself.")));
    }
    let at_least = |floor: &str| Version::parse(floor).is_ok_and(|f| v >= f);
    if !feed.min_supported.as_deref().is_none_or(at_least) {
        return Err(Nothing::NotAllowed(format!(
            "{l} is older than 6529's list supports, so it doesn't install by itself."
        )));
    }
    if !install::chain_floor(day).is_none_or(at_least) {
        return Err(Nothing::NotAllowed(format!(
            "{l} is older than the 6529 chain needs now, so it doesn't install by itself. Install a newer release \
             from the Update page once it's out."
        )));
    }
    let files: Vec<UpdateFile> = latest
        .files
        .iter()
        .filter(|f| f.name != releases::notes::NOTES_FILE)
        .map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
        .collect();
    let file = install.pick(&files).cloned().ok_or_else(|| {
        Nothing::NotAllowed(format!(
            "6529's list has no file of {l} for this computer, so it doesn't install by itself."
        ))
    })?;
    let r = ready.ok_or_else(|| Nothing::NotDownloaded("no checked download".into()))?;
    if (r.version.as_str(), r.name.as_str(), r.size, r.sha256.as_str(), r.install.as_str())
        != (latest.version.as_str(), file.name.as_str(), file.size, file.sha256.as_str(), install.word())
    {
        return Err(Nothing::NotDownloaded(format!(
            "the node's download is {} {}, not {}",
            r.version, r.name, file.name
        )));
    }
    // Adjacent releases read each other's records; releases further apart
    // may not, so going back is only to an adjacent one.
    // Never to a release the list no longer allows (unsafe, below its
    // minimum or the chain's floor): Go back's own rule.
    let back = if between(feed, &a.current, &latest.version) {
        sm::Back::Between
    } else if !crate::update::may_go_back(feed, &a.current, &latest.version, day, true)
        && !repair_allowed(feed, &latest.version, &a.current, day)
    {
        sm::Back::NotAllowed
    } else {
        sm::Back::Yes
    };
    Ok((a.current, Plan { version: latest.version.clone(), src: run_update.join(&file.name), file, back }))
}

/// Whether the list holds a release strictly between `low` and `high`.
pub fn between(feed: &Feed, low: &str, high: &str) -> bool {
    let (Ok(lo), Ok(hi)) = (Version::parse(low), Version::parse(high)) else { return true };
    let inside = |v: &str| Version::parse(v).is_ok_and(|x| x > lo && x < hi);
    // One taken off the list and named unsafe may have run, and kept
    // records, here too.
    feed.releases.iter().any(|r| inside(&r.version)) || feed.unsafe_versions.iter().any(|u| inside(&u.version))
}

pub use releases::assess::LIST_FRESH_DAYS;

/// The updater's line while the list it would install from is older than
/// [`LIST_FRESH_DAYS`]: the page shows it in place of "It installs within
/// 15 minutes.", which would never come true.
pub const STALE_LIST: &str =
    "6529's release list on this computer is more than 30 days old. Check for updates before installing or going back.";

/// Opens a file the node wrote, in its data folder `data`, for reading, as
/// the updater (root, or SYSTEM) must: never a link, never anything but a
/// regular file (a FIFO or a pipe would hang the run).
///
/// - Unix: open the data folder and each component below it without
///   following links. Check ownership against the same open folder.
/// - Windows: the path below `data` is opened with no reparse point
///   followed anywhere in it, a link or a junction refused
///   ([`windows::open_below`]; on a Windows before 10 version 1803, the
///   link itself is opened, never what it points to, and refused). The
///   open lends a pipe SYSTEM's identity for identification only. Then the
///   open file must be in `data` as Windows resolves both, have one name
///   (no hard link to a file elsewhere), and be the service's, or SYSTEM's,
///   the administrators' or the updater's own account's
///   ([`windows::check_node_file`]).
///
/// # Errors
///
/// It can't be opened, or isn't such a file.
pub fn open_node_file(data: &Path, path: &Path) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    let (f, dir) = unixfs::open_below(data, path)?;
    #[cfg(windows)]
    let f = {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_OPEN_REPARSE_POINT, SECURITY_IDENTIFICATION};
        let mut o = std::fs::OpenOptions::new();
        o.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).security_qos_flags(SECURITY_IDENTIFICATION);
        windows::open_below(data, path, &o)?
    };
    #[cfg(not(any(unix, windows)))]
    let f = std::fs::File::open(path)?;
    let m = f.metadata()?;
    if !m.is_file() {
        return Err(std::io::Error::other("not a regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if dir.metadata()?.uid() != m.uid() {
            return Err(std::io::Error::other("not owned by its folder's owner"));
        }
        // Run as root, a file of root's is never one the node wrote.
        // SAFETY: geteuid has no preconditions and can't fail.
        #[allow(unsafe_code)]
        let euid = unsafe { libc::geteuid() };
        if euid == 0 && m.uid() == 0 {
            return Err(std::io::Error::other("owned by root, not by the validator"));
        }
    }
    #[cfg(windows)]
    windows::check_node_file(data, &f)?;
    #[cfg(not(any(unix, windows)))]
    let _ = data;
    Ok(f)
}

/// A file the node wrote in its data folder `data` ([`open_node_file`]),
/// at most `max` bytes.
///
/// # Errors
///
/// It can't be read, isn't such a file, or is larger.
pub fn read_node_file(data: &Path, path: &Path, max: u64) -> std::io::Result<Vec<u8>> {
    let mut b = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(open_node_file(data, path)?, max + 1), &mut b)?;
    if b.len() as u64 > max {
        return Err(std::io::Error::other("larger than expected"));
    }
    Ok(b)
}

/// Copies the open file `src` into `dir` as `name` and checks the copy:
/// exactly `size` bytes with SHA-256 `sha256`. The copy is what gets
/// installed, so nothing the node writes can change the bytes between the
/// check and the install. The caller opens `src`: a file of the node's
/// with [`open_node_file`], one of the updater's own as it is.
///
/// # Errors
///
/// Why not; a copy that doesn't match is removed.
pub fn copy_checked(src: std::fs::File, dir: &Path, name: &str, size: u64, sha256: &str) -> Result<PathBuf, String> {
    if !install::safe_name(name) {
        return Err("the file's name isn't valid".into());
    }
    let _ = std::fs::remove_dir_all(dir);
    make_own_folder(dir)?;
    let dst = dir.join(name);
    let copied = (|| -> std::io::Result<bool> {
        let to = std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&dst)?;
        updater_6529::Artifact { size, sha256 }.stage(src, &to)
    })();
    match copied {
        Ok(true) => Ok(dst),
        Ok(false) => {
            let _ = std::fs::remove_file(&dst);
            Err("the download doesn't match 6529's release list".into())
        }
        Err(e) => {
            let _ = std::fs::remove_file(&dst);
            tracing::debug!("{}: {e}", dst.display());
            if disk_full(&e) {
                return Err(DISK_FULL.into());
            }
            Err("the download couldn't be read".into())
        }
    }
}

/// The holder's Stop is on file (`service-stopped`): `Some(true)`; not:
/// `Some(false)`; can't tell: `None`, which counts as not stopped.
pub fn stopped_on_file(data: &DataDir) -> Option<bool> {
    match std::fs::symlink_metadata(data.root().join(node_api::sm::intent::STOPPED_FILE)) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(_) => None,
    }
}

/// The run `run/api.json` names: its token, which is new each run, hashed,
/// so the token itself goes nowhere.
fn run_mark(data: &DataDir) -> Option<String> {
    use sha2::Digest;
    let f = api_file(data)?;
    Some(releases::hex(&sha2::Sha256::digest(format!("{}\n{}", f.url, f.token).as_bytes()))[..16].to_string())
}

/// What the updater takes of `run/api.json`: the address and the token,
/// and nothing else, so a release that adds or drops a field there is
/// still read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiAt {
    /// `http://IP:PORT`.
    pub url: String,
    /// The run's token.
    pub token: String,
}

impl ApiAt {
    /// `run/api.json`'s `url` and `token`, read loosely.
    pub fn parse(bytes: &[u8]) -> Option<ApiAt> {
        let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).map(str::to_string);
        Some(ApiAt { url: s("url")?, token: s("token")? })
    }
}

/// What the status says while the validator runs without its page on this
/// computer ([`page_elsewhere`]): the updater can't ask it about the vote
/// or watch a new release, so nothing installs by itself.
pub const NO_PAGE_LINE: &str = "Updates can't install by themselves while the validator runs without its page on \
                                this computer. Turn the page on, or install each update by hand.";

/// Whether an address as config.toml's `[ui] bind` or `run/api.json`
/// gives it (`127.0.0.1:8080`, `http://[::1]:8080/`, `localhost:8080`)
/// is this computer's own loopback.
fn loopback(address: &str) -> bool {
    let address = address.trim();
    let host = address.strip_prefix("http://").unwrap_or(address).split('/').next().unwrap_or("");
    match host.parse::<std::net::SocketAddr>() {
        // Every interface includes this computer's own.
        Ok(a) => a.ip().is_loopback() || a.ip().is_unspecified(),
        Err(_) => host.rsplit_once(':').is_some_and(|(h, _)| h.eq_ignore_ascii_case("localhost")),
    }
}

/// Whether the validator runs without its page on this computer's own
/// loopback, so the updater can never ask it anything: `[ui] enabled =
/// false` or a `[ui] bind` elsewhere in its config.toml, or a
/// `run/api.json` that names another address. A validator with its page
/// that doesn't answer is another case: its silence counts.
fn page_elsewhere(config: Option<&node_api::config::Validated>, data: &DataDir) -> bool {
    // Where the node listens, as it reads its own config (`listen`): this
    // install's own port on loopback, or every interface with `lan`, is
    // here; an address of the holder's is here when loopback or every
    // interface.
    let off = config.is_some_and(|v| {
        !v.config.ui.enabled
            || match v.config.ui.listen() {
                Ok(node_api::config::UiListen::Own(a)) => !(a.ip().is_loopback() || a.ip().is_unspecified()),
                Ok(node_api::config::UiListen::Install(_)) | Err(_) => false,
            }
    });
    let named_elsewhere = read_node_file(data.root(), &data.api_file(), 4096)
        .ok()
        .and_then(|b| ApiAt::parse(&b))
        .is_some_and(|f| !loopback(&f.url));
    off || named_elsewhere
}

/// `run/api.json`, read as any file the node writes, when it names this
/// computer's own address: the updater asks nothing elsewhere.
fn api_file(data: &DataDir) -> Option<ApiAt> {
    let bytes = read_node_file(data.root(), &data.api_file(), 4096).ok()?;
    let f = ApiAt::parse(&bytes)?;
    let host = f.url.strip_prefix("http://")?.split('/').next()?;
    let addr: std::net::SocketAddr = host.parse().ok()?;
    addr.ip().is_loopback().then_some(f)
}

/// What the updater reads of the node's status (`GET /api/v1/status`): the
/// release it runs, its answer to "is now a safe gap?", and on probation
/// the day's vote. Nothing else. During the watch, and the check after
/// going back, the updater is
/// the release before, reading another release's status: one that may add
/// fields, kinds and values, or drop some. None of that may make a healthy
/// release count as silent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The release it runs, as 6529's list names it: the node's own answer
    /// from its software ID (`update.current`, when `update.listed`), else
    /// the name it was built with (`release`).
    pub release: String,
    /// Its answer to "is now a safe gap?" (`restart_gap`).
    pub gap: Gap,
    /// The votes of the cycles it lists (`cycles`, the last eight), as the
    /// probation reads them ([`install::vote_of`]).
    pub votes: Vec<sm::Vote>,
    /// The node's own time (`now_unix`), which its records keep.
    pub now: Option<u64>,
}

/// What an install waits for while the node's answer to "is now a safe
/// gap?" is one this release can't read.
pub const GAP_UNREAD: &str = "It installs once the validator can restart without missing a duty.";

impl Probe {
    /// The probe of a status's JSON, read as loosely as it can be: `None`
    /// only when it isn't a JSON object naming its release. A gap this
    /// release can't read waits ([`GAP_UNREAD`]); none at all (a release
    /// before the hook) is this release's rule on the status, when that
    /// status reads as this release's, else waits too.
    pub fn parse(body: &[u8]) -> Option<Probe> {
        let v: serde_json::Value = serde_json::from_slice(body).ok()?;
        let name = |x: Option<&serde_json::Value>| {
            x.and_then(|r| r.as_str()).filter(|r| install::safe_name(r)).map(str::to_string)
        };
        // The list's name for what runs, found by its software ID as the
        // updater finds `from` and `to`: `release` is set by hand at each
        // release, and one left unchanged must not make a healthy release
        // look like another.
        // No update view yet (a status made before the node has one): what
        // runs can't be named, so it counts as no answer.
        let update = v.get("update").filter(|u| u.is_object())?;
        let listed = Some(update).filter(|u| u.get("listed").and_then(|l| l.as_bool()) == Some(true));
        let release = name(listed.and_then(|u| u.get("current"))).or_else(|| name(v.get("release")))?;
        let now = v.get("now_unix").and_then(serde_json::Value::as_u64);
        // Each cycle's vote, with this computer's keys: a record this
        // release can't read is left out, never the whole answer.
        let paused = v.get("signing_paused").and_then(serde_json::Value::as_bool) == Some(true);
        // The days the node's signing record refused for good.
        let refused: Vec<u64> = v
            .get("alerts")
            .and_then(|a| a.as_array())
            .map(|alerts| {
                alerts
                    .iter()
                    .filter(|a| {
                        let code = a.get("code").and_then(|c| c.as_str()).unwrap_or_default();
                        let level = a.get("level").and_then(|l| serde_json::from_value(l.clone()).ok());
                        level.is_some_and(|l| install::signer_refused(code, l))
                    })
                    .filter_map(|a| a.get("cycle_day")?.as_u64())
                    .collect()
            })
            .unwrap_or_default();
        let mine: Option<Vec<String>> = v.get("keys").and_then(|k| k.as_array()).map(|keys| {
            keys.iter().filter_map(|k| k.get("key")?.get("key_id")?.as_str().map(str::to_string)).collect()
        });
        let votes = v
            .get("cycles")
            .and_then(|c| c.as_array())
            .map(|cycles| {
                cycles
                    .iter()
                    .filter_map(|c| serde_json::from_value::<node_api::status::CycleRecord>(c.clone()).ok())
                    .map(|r| install::vote_of(&r, paused, mine.as_deref(), refused.contains(&u64::from(r.day))))
                    .collect()
            })
            .unwrap_or_default();
        let unread = || Gap::Wait(GAP_UNREAD.into());
        let gap = match v.get("restart_gap") {
            None | Some(serde_json::Value::Null) => serde_json::from_value::<node_api::status::StatusSnapshot>(v)
                .map_or_else(|_| unread(), |s| install::restart_gap(&s)),
            Some(serde_json::Value::String(s)) if s == "Safe" => Gap::Safe,
            Some(serde_json::Value::Object(m)) if m.len() == 1 => match m.get("Wait").and_then(|w| w.as_str()) {
                Some(why) if !why.is_empty() && why.len() <= 400 && !why.chars().any(char::is_control) => {
                    Gap::Wait(why.into())
                }
                _ => unread(),
            },
            // A kind this release doesn't know: not now.
            Some(_) => unread(),
        };
        Some(Probe { release, gap, votes, now })
    }
}

/// What the node's status says, when it answers within [`STATUS_WITHIN`] in
/// all: an answer that trickles counts as none. The node proves first that
/// it holds `run/api.json`'s token; then its status is read with the
/// updater's small limits ([`STATUS_MAX`]), and each request ends by itself
/// within [`ASK_WITHIN`], so the thread doesn't outlive the look by long.
fn node_probe(data: &DataDir) -> Option<Probe> {
    let f = api_file(data)?;
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("updater-status".into())
        .spawn(move || {
            let got = crate::api_client::Api::new(&f.url, &f.token).ok().and_then(|api| {
                let api = api.with_timeout(Duration::from_secs(8)).with_limits(STATUS_MAX, ASK_WITHIN);
                api.check_identity().ok()?;
                let (code, body) = api.request("GET", "/api/v1/status", None).ok()?;
                (200..300).contains(&code).then(|| Probe::parse(&body)).flatten()
            });
            let _ = tx.send(got);
        })
        .ok()?;
    rx.recv_timeout(STATUS_WITHIN).ok().flatten()
}

/// The pauses ([`SAMPLE_EVERY`] each) between the three looks of a run on
/// probation: about two minutes in all.
pub const PROBATION_LOOK_PAUSES: u32 = 6;

/// How long one look at the node may take, in all: its two requests.
pub const STATUS_WITHIN: Duration = Duration::from_secs(45);

/// How long each of a look's two requests may take, in all.
pub const ASK_WITHIN: Duration = Duration::from_secs(20);

/// The largest answer the updater reads from the node (a status is a few
/// tens of KB).
pub const STATUS_MAX: usize = 2 << 20;

/// The node's answer to "is now a safe gap?".
pub fn gap_of(probe: Option<&Probe>) -> Gap {
    probe.map_or(Gap::Unanswered, |p| p.gap.clone())
}

/// `validator update install-ready`.
///
/// # Errors
///
/// The updater's folder can't be made or used.
pub fn run(p: &Parsed) -> Res<()> {
    let data = crate::common::data_dir(p);
    let sys = here().ok_or_else(|| {
        Fail::failed(
            "This validator isn't installed by the .msi, the .deb or the Mac app, so it updates by hand: download \
             the new release from the download page.",
        )
    })?;
    run_on(&*sys, &data, releases::TRUSTED, &Real)
}

/// What `validator update install-ready` runs on `sys`, which the Windows
/// task, the systemd timer and the Mac agent all start: a run that found
/// the lock taken ([`Ran::Busy`]) ends well, so the scheduler sees no
/// failure; only an error, such as a lock that can't be opened or taken,
/// ends otherwise.
fn run_on(sys: &dyn System, data: &DataDir, trust: Trust<'_>, env: &dyn Env) -> Res<()> {
    run_here(sys, data, trust, env).map(|_| ())
}

/// The system of this computer, when this program is an install that
/// updates by itself.
fn here() -> Option<Box<dyn System>> {
    #[cfg(windows)]
    return windows::here().map(|s| Box::new(s) as Box<dyn System>);
    #[cfg(target_os = "linux")]
    return linux::here().map(|s| Box::new(s) as Box<dyn System>);
    #[cfg(target_os = "macos")]
    return macos::here().map(|s| Box::new(s) as Box<dyn System>);
    #[allow(unreachable_code)]
    None
}

/// What [`run_here`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ran {
    /// The run went through.
    Done,
    /// The lock was taken ("Another run of the updater is under way."), so
    /// this run did nothing; the next one runs. In a process that runs
    /// updaters on several threads (the tests), a child forked while one
    /// held the lock holds it too, until it starts its own program.
    Busy,
}

/// One run of the updater on `sys` for the node at `data`, trusting lists
/// signed and co-signed with `trust`'s keys ([`releases::TRUSTED`]).
///
/// # Errors
///
/// The updater's folder can't be made or used.
pub fn run_here(sys: &dyn System, data: &DataDir, trust: Trust<'_>, env: &dyn Env) -> Res<Ran> {
    // What the updater makes is its own (its copy of the file, its state,
    // its log); only the two files the node shows are readable to others.
    #[cfg(unix)]
    {
        // SAFETY: umask has no preconditions and can't fail.
        #[allow(unsafe_code)]
        let _ = unsafe { libc::umask(0o077) };
    }
    let own = sys.own_dir().map_err(Fail::failed)?;
    let log = Log::new(Some(&own));
    // One updater at a time: the system starts the next run while one may
    // still watch a new release.
    let lock_path = sys.lock_file(&own);
    let lock = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&lock_path)
        .map_err(|e| Fail::failed(format!("{} can't be opened ({})", lock_path.display(), io_words(&e))))?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => {
            println!("Another run of the updater is under way.");
            return Ok(Ran::Busy);
        }
        Err(std::fs::TryLockError::Error(e)) => {
            return Err(Fail::failed(format!("{} can't be locked ({})", lock_path.display(), io_words(&e))));
        }
    }
    // Before the run's work: a way back across a version drop cut short is
    // finished first (Windows), then the validator's own service is kept
    // running (the Mac), so a watch of a new release finds it running. No
    // system does both today.
    sys.finish_cut_short(&own, data, &log, trust);
    if let Some(line) = sys.keep_validator(data) {
        log.line(&line);
    }
    let mut u = Updater {
        sys,
        data,
        trust,
        env,
        own: own.clone(),
        log,
        kept: read_kept(&own, trust, env.now()),
        feed: None,
        disputed: false,
        plan: None,
        unanswered: false,
        start: (env.now(), env.mono()),
        named: false,
        told: false,
        skipped: None,
        skipped_for: None,
        installed: None,
    };
    if let Some(first) = u.tick() {
        u.drive(first);
    }
    Ok(Ran::Done)
}

/// Whether release `version` came before the first release with the
/// updater ([`crate::update::FIRST_AUTO`]).
pub fn before_the_updater(version: &str) -> bool {
    matches!(
        (Version::parse(version), Version::parse(crate::update::FIRST_AUTO)),
        (Ok(v), Ok(first)) if v < first
    )
}

/// The node reads the updater's status and result: readable to all on
/// Unix; on Windows to the validator's service alone, whose own list each
/// file is given ([`windows::shown_to_validator`]).
fn readable(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644))?;
    }
    #[cfg(windows)]
    windows::shown_to_validator(path)?;
    let _ = path;
    Ok(())
}

/// An I/O error as a line may carry it. On Windows its number (`Windows
/// error 5`), never Windows' message, which is translated: a line can reach
/// the page, which is English everywhere. Elsewhere the C library's words,
/// which are English, since Rust never sets a locale.
pub fn io_words(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(n) if cfg!(windows) => format!("Windows error {n}"),
        _ => e.to_string(),
    }
}

/// Makes the folder `dir` for the updater's own copy of a file. On Windows
/// it is made with its list in one call, the administrators' and SYSTEM's
/// alone ([`windows::make_private_dir`]); elsewhere the umask of the run
/// keeps it to root (or the Mac's user).
fn make_own_folder(dir: &Path) -> Result<(), String> {
    #[cfg(windows)]
    return windows::make_private_dir(dir);
    #[cfg(not(windows))]
    std::fs::create_dir_all(dir).map_err(|e| format!("{} couldn't be made ({})", dir.display(), io_words(&e)))
}

/// The state kept in `own`. Its list floor is never below the sequence of
/// the list kept beside it ([`LIST_FILE`], verified with `trust`): a state
/// file that can't be read starts the machine again from idle, but doesn't
/// let the node hand over an older list.
fn read_kept(own: &Path, trust: Trust<'_>, now: u64) -> Kept {
    let mut k = match std::fs::read(own.join(STATE_FILE)) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
            Log::new(Some(own)).line(&format!(
                "the state file can't be read in full ({e}); starting again from idle, with its refused release"
            ));
            lenient_kept(&b)
        }),
        Err(_) => Kept::default(),
    };
    if let Some(f) = kept_list(own, trust, now) {
        k.floor = k.floor.max(f.sequence);
    }
    k
}

/// What a state file this release can't read in full still gives (one a
/// newer release wrote, before going back here): the refused release, the
/// one installed last and the one seen, and the floor, each read loosely.
/// The machine starts again from idle, but a release refused stays refused.
fn lenient_kept(bytes: &[u8]) -> Kept {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(bytes) else { return Kept::default() };
    let m = &v["machine"];
    let refused = |r: &serde_json::Value| {
        Some(sm::Refused {
            version: r.get("version")?.as_str()?.to_string(),
            sha256: r.get("sha256")?.as_str()?.to_string(),
            // A kind this release doesn't know: refused all the same.
            why: r.get("why").and_then(|w| serde_json::from_value(w.clone()).ok()).unwrap_or_default(),
        })
    };
    Kept {
        machine: sm::State {
            refused: refused(&m["refused"]),
            installed_last: refused(&m["installed_last"]),
            installed_seen: m["installed_seen"].as_str().map(str::to_string),
            ..sm::State::default()
        },
        floor: v["floor"].as_u64().unwrap_or(0),
        unnamed_runs: 0,
        settings_back: None,
        disk_full_at: None,
        first_repair: None,
    }
}

/// The program as the holder's Go back compares it, before and after:
/// [`program_file_of`], and on Windows its file index, which a file made
/// again under the same name never keeps (NTFS keeps its creation time for
/// 15 seconds).
fn program_now(path: &Path) -> Option<String> {
    #[cfg(windows)]
    let index = windows::file_index(path).unwrap_or(0);
    #[cfg(not(windows))]
    let index = 0;
    program_file_of(path).map(|f| format!("{f}:{index}"))
}

/// The program at `path` as a file: its size and times, and on Unix its
/// device and inode. Another value means it was replaced.
pub fn program_file_of(path: &Path) -> Option<String> {
    let m = std::fs::metadata(path).ok()?;
    let ns = |t: std::io::Result<SystemTime>| {
        t.ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos())
    };
    #[cfg(unix)]
    let more = {
        use std::os::unix::fs::MetadataExt;
        format!("{}:{}", m.dev(), m.ino())
    };
    #[cfg(not(unix))]
    let more = ns(m.created()).to_string();
    Some(format!("{}:{}:{more}", m.len(), ns(m.modified())))
}

/// The list kept in `own` that last named the installed release
/// ([`NAMED_LIST_FILE`]), verified again with `trust`, its co-signature too.
fn named_list(own: &Path, trust: Trust<'_>, now: u64) -> Option<Feed> {
    cached_list(&own.join(NAMED_LIST_FILE), trust, now).map(|h| h.feed)
}

/// The list kept in `own` by the last run that verified one
/// ([`LIST_FILE`]), verified again with `trust`, its co-signature too.
fn kept_list(own: &Path, trust: Trust<'_>, now: u64) -> Option<Feed> {
    cached_list(&own.join(LIST_FILE), trust, now).map(|h| h.feed)
}

fn cached_list(path: &Path, trust: Trust<'_>, now: u64) -> Option<Held> {
    let mut b = Vec::new();
    let f = std::fs::File::open(path).ok()?;
    std::io::Read::read_to_end(&mut std::io::Read::take(f, 256 * 1024), &mut b).ok()?;
    let (j, s) = releases::envelope::decode(&b).ok()?;
    Held::verify_at(j, s, trust, now).ok()
}

/// A file in the updater's folder, written whole: a temporary file of its
/// own, then a rename over the old one.
fn write_whole(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_whole_as(dir, name, bytes, false)
}

/// [`write_whole`]; `shown`: the file is one the node reads, readable to it
/// ([`readable`]) before the rename, so it is never there unreadable.
fn write_whole_as(dir: &Path, name: &str, bytes: &[u8], shown: bool) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    if shown {
        if let Err(e) = readable(&tmp) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
    }
    std::fs::rename(&tmp, dir.join(name))
}

struct Updater<'a> {
    sys: &'a dyn System,
    data: &'a DataDir,
    trust: Trust<'a>,
    env: &'a dyn Env,
    own: PathBuf,
    log: Log,
    kept: Kept,
    feed: Option<Feed>,
    /// Two verified lists at one sequence disagree. Neither permits a
    /// way back on this run.
    disputed: bool,
    plan: Option<Plan>,
    /// The first check got no answer from a node the holder hadn't stopped.
    /// Only the machine can allow this after an hour without an answer.
    unanswered: bool,
    /// The run's start: the wall clock's and [`Env::mono`]'s.
    start: (u64, u64),
    /// This run named the installed release from 6529's list.
    named: bool,
    /// This run's facts say [`System::finished_as_told`]: forgotten once
    /// the state keeps it.
    told: bool,
    /// Why this run installs nothing, for the status, when the node can't
    /// see it ([`Nothing::skipped`], [`CONFIG_UNREAD_LINE`]).
    skipped: Option<String>,
    /// The release [`Updater::skipped`] is about, when it is about one.
    skipped_for: Option<String>,
    /// The release installed, as this run named it (the system's `back_ready`).
    installed: Option<String>,
}

impl Updater<'_> {
    /// The machine's time within this run: the wall clock at its start,
    /// moved on by the clock that never goes back.
    fn now(&self) -> u64 {
        self.start.0 + self.env.mono().saturating_sub(self.start.1)
    }

    /// Whether the program installed now is a release other than each of
    /// `versions`, by software ID: proof the holder installed another by
    /// hand. Only a release's program counts, and only when the list
    /// names every one of `versions` (a release taken off the list isn't
    /// taken for another); names set by hand are never compared.
    fn installed_other(&self, feed: &Feed, versions: &[&str]) -> bool {
        installed_other(self.sys, feed, versions)
    }

    /// Keeps config.toml as it is, before an install over `from`, with its
    /// record last; none (the defaults), or one that can't be read as the
    /// node's own file, and going back leaves it as it is.
    fn keep_config(&self, from: &str) {
        let _ = std::fs::remove_file(self.own.join(CONFIG_KEPT_RECORD));
        let _ = std::fs::remove_file(self.own.join(CONFIG_KEPT));
        let f = match open_node_file(self.data.root(), &self.data.config()) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                self.log.line("no config.toml to keep: going back leaves the defaults");
                return;
            }
            Err(e) => {
                self.log.line(&format!("config.toml can't be kept ({}): going back leaves it as it is", io_words(&e)));
                return;
            }
        };
        let owner = self.sys.file_owner(&f);
        let mut bytes = Vec::new();
        let read = std::io::Read::read_to_end(&mut std::io::Read::take(f, CONFIG_MAX + 1), &mut bytes);
        if read.is_err() || bytes.len() as u64 > CONFIG_MAX {
            self.log.line("config.toml can't be kept: going back leaves it as it is");
            return;
        }
        let record = ConfigKept { version: from.into(), owner };
        let kept = serde_json::to_vec(&record).map_err(std::io::Error::other).and_then(|r| {
            write_whole(&self.own, CONFIG_KEPT, &bytes).and_then(|()| write_whole(&self.own, CONFIG_KEPT_RECORD, &r))
        });
        match kept {
            Ok(()) => self.log.line(&format!("kept config.toml for going back to {from}")),
            Err(e) => {
                let _ = std::fs::remove_file(self.own.join(CONFIG_KEPT));
                self.log
                    .line(&format!("config.toml couldn't be kept ({}): going back leaves it as it is", io_words(&e)));
            }
        }
    }

    /// Puts config.toml back as it was before the install over `to`, the
    /// release gone back to: `Ok(true)` when it changed since. Nothing
    /// kept for `to`, or no change: `Ok(false)`, left as it is.
    ///
    /// # Errors
    ///
    /// It changed and can't be put back ([`System::put_config`]).
    fn config_back(&self, to: &str, feed: &Feed) -> Result<Option<ConfigBack>, String> {
        let record = std::fs::read(self.own.join(CONFIG_KEPT_RECORD))
            .ok()
            .and_then(|b| serde_json::from_slice::<ConfigKept>(&b).ok())
            .filter(|r| r.version == to);
        let kept = record.as_ref().and_then(|_| std::fs::read(self.own.join(CONFIG_KEPT)).ok());
        let (Some(record), Some(kept)) = (record, kept) else {
            self.log.line(&format!("no config.toml kept for {to}: going back leaves it as it is"));
            return Ok(None);
        };
        let now = match read_node_file(self.data.root(), &self.data.config(), CONFIG_MAX) {
            Ok(b) => Some(b),
            // None now: the release gone back to starts on its defaults.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => None,
        };
        if now.as_deref() == Some(kept.as_slice()) {
            return Ok(None);
        }
        // This program is the release gone back to (the watch's run), and
        // it reads the file as it is: nothing to put back.
        if self.is_release(feed, to)
            && now
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .is_some_and(|t| node_api::Config::parse(t).ok().and_then(|c| c.validate().ok()).is_some())
        {
            self.log.line(&format!("config.toml changed since {to} ran, and {to} reads it: left as it is"));
            return Ok(None);
        }
        if !self.sys.puts_config() {
            self.log.line(&format!("config.toml changed since {to} ran, and this system can't put it back"));
            return Err(CANT_PUT_BACK.into());
        }
        Ok(Some(ConfigBack { kept, owner: record.owner, now }))
    }

    /// Whether the program installed now is the release `version` of
    /// `feed`, by its software ID.
    fn installed_is(&self, feed: &Feed, version: &str) -> bool {
        let (id, kind) = crate::software::software_id_of(&self.sys.installed_program(), crate::software::target(), "");
        kind == crate::software::Kind::Release
            && feed.releases.iter().any(|r| r.version == version && r.software_id() == Some(id))
    }

    /// Whether this program is the release `version` of `feed`, by its
    /// software ID.
    fn is_release(&self, feed: &Feed, version: &str) -> bool {
        let Ok(exe) = std::env::current_exe() else { return false };
        let (id, kind) = crate::software::software_id_of(&exe, crate::software::target(), "");
        kind == crate::software::Kind::Release
            && feed.releases.iter().any(|r| r.version == version && r.software_id() == Some(id))
    }

    /// Keeps the state; `false` when it couldn't.
    fn save(&self) -> bool {
        let saved = serde_json::to_vec_pretty(&self.kept)
            .map_err(std::io::Error::other)
            .and_then(|b| write_whole(&self.own, STATE_FILE, &b));
        if let Err(e) = &saved {
            self.log.line(&format!("the state couldn't be saved ({})", io_words(e)));
        }
        saved.is_ok()
    }

    /// The list the node holds, verified with this program's keys, its
    /// co-signature too, at or above the floor (which then rises to it).
    /// Return the exact envelope checked here alongside the parsed list.
    fn verified_list(&mut self) -> Result<(Feed, Vec<u8>), String> {
        let bytes = read_node_file(self.data.root(), &self.data.update().join(crate::update::HELD_FILE), 256 * 1024)
            .map_err(|e| format!("the node holds no release list ({})", io_words(&e)))?;
        let held = releases::envelope::decode(&bytes)
            .and_then(|(j, s)| Held::verify_at(j, s, self.trust, self.env.now()))
            .map_err(|e| format!("the release list the node holds doesn't verify ({e})"))?;
        if held.feed.sequence < self.kept.floor {
            return Err(format!(
                "the release list the node holds ({}) is older than the one checked before ({})",
                held.feed.sequence, self.kept.floor
            ));
        }
        let newer = held.feed.sequence > self.kept.floor;
        if !newer {
            if let Some(old) = cached_list(&self.own.join(LIST_FILE), self.trust, self.env.now())
                .filter(|old| old.feed.sequence == held.feed.sequence && old.feed != held.feed)
            {
                self.disputed = true;
                return Err(crate::update::disagreement(&old, &held));
            }
        }
        self.kept.floor = held.feed.sequence;
        // Once a list: its post-quantum co-signature verified, and with
        // which key (a list without one never gets here).
        if newer {
            self.log.line(&format!(
                "release list {}: {}",
                held.feed.sequence,
                releases::pq::check(&held.json, self.trust.pq).words()
            ));
        }
        // Kept in its own folder: a way back still has a list when the node's
        // stops verifying (the release that failed may have broken it).
        write_whole(&self.own, LIST_FILE, &bytes)
            .map_err(|e| format!("the list couldn't be kept ({})", io_words(&e)))?;
        Ok((held.feed, bytes))
    }

    fn launch(&self, snapshot: &Feed, version: &str, launch: Launch<'_>) -> Result<(), String> {
        if matches!(launch, Launch::Install) {
            let enabled = self.config().is_some_and(|c| c.update_auto && c.update_check);
            if !enabled {
                return Err("Automatic updates are off or the settings cannot be read.".into());
            }
        }
        check_launch(self.data, &self.own, snapshot, self.trust, self.env.now(), version, launch)
    }

    fn config(&self) -> Option<node_api::Validated> {
        // Read as any file the node writes. Never log the contents.
        read_node_file(self.data.root(), &self.data.config(), 1 << 20)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|t| node_api::Config::parse(&t).ok())
            .and_then(|c| c.validate().ok())
    }

    /// The facts of this run.
    fn facts(&mut self, before_install: bool) -> Facts {
        // A status request can wait 45 seconds. At the last check, read the
        // settings, list and clock after that wait, while installs are locked.
        let mut status = if before_install { self.env.status(self.data) } else { None };
        let now = self.env.now();
        let config = self.config();
        // Read as a switch only: nothing else of it is the updater's to
        // take (the network isn't: the floors apply everywhere).
        let unread = config.is_none();
        let page_gone = page_elsewhere(config.as_ref(), self.data) || self.sys.service_without_page();
        let no_page = page_gone.then(|| {
            self.log.line("the validator runs without its page on this computer: nothing installs by itself");
            NO_PAGE_LINE.to_string()
        });
        let mut auto = match config {
            Some(v) => v.update_auto && v.update_check,
            None => {
                self.log.line("config.toml can't be read, or isn't valid: nothing installs");
                false
            }
        };
        // The node, which reads its own config.toml, can't see this: said in
        // the status.
        self.skipped = unread.then(|| CONFIG_UNREAD_LINE.to_string());
        self.skipped_for = None;
        let (installed_id, kind) =
            crate::software::software_id_of(&self.sys.installed_program(), crate::software::target(), "");
        let installed_id = (kind == crate::software::Kind::Release).then_some(installed_id);
        // Named by software ID in 6529's list: the node's, verified, else
        // the one the updater kept. Never by the name built in.
        let mut installed = None;
        let mut stale = None;
        // A full disk met within the hour: said, and tried again after.
        let full = match self.kept.disk_full_at {
            Some(t) if now.saturating_sub(t) < DISK_FULL_WAIT => Some(DISK_FULL_LINE.to_string()),
            Some(_) => {
                self.kept.disk_full_at = None;
                None
            }
            None => None,
        };
        self.plan = None;
        let mut candidate = None;
        // 6529's list makes the update urgent, or its deadline for the
        // release installed is near (deadline_opens): either cuts through a
        // probation.
        let mut urgent = false;
        // That deadline, when it is what cuts through.
        let mut deadline = None;
        match self.verified_list() {
            Err(why) => {
                self.log.line(&why);
                if let Some(kept) = named_list(&self.own, self.trust, now) {
                    let a = assess(&kept, &Build { software_id: installed_id, version: node_api::RELEASE });
                    installed = a.listed.then_some(a.current);
                }
            }
            Ok((feed, envelope)) => {
                let ready = read_node_file(
                    self.data.root(),
                    &install::dir(self.data.root()).join(install::READY_FILE),
                    16 * 1024,
                )
                .ok()
                .and_then(|b| Ready::parse(&b).ok());
                let run_update = install::dir(self.data.root());
                let a = assess(&feed, &Build { software_id: installed_id, version: node_api::RELEASE });
                urgent = a.verdict() == releases::assess::Verdict::Urgent;
                if let Some(t) = a.deadline_unix.filter(|t| !urgent && now >= deadline_opens(*t)) {
                    deadline = Some(t);
                    urgent = true;
                }
                if a.listed {
                    installed = Some(a.current.clone());
                    if let Err(e) = node::store::write_durably(&self.own, NAMED_LIST_FILE, &envelope) {
                        self.log.line(&format!("the named list couldn't be kept ({})", io_words(&e)));
                    }
                } else if let Some(kept) = named_list(&self.own, self.trust, now) {
                    // The node's list no longer names it (dropped since):
                    // the one kept may.
                    let k = assess(&kept, &Build { software_id: installed_id, version: node_api::RELEASE });
                    installed = k.listed.then_some(k.current);
                }
                match offered(&feed, self.sys.install(), installed_id, now, ready.as_ref(), &run_update) {
                    Ok((_, plan)) if !self.trust.allows_release(&plan.version) => {
                        self.log.line("the offered release predates required post-quantum signatures");
                    }
                    Ok((_, plan)) => {
                        candidate = Some(Candidate {
                            version: plan.version.clone(),
                            sha256: plan.file.sha256.clone(),
                            back: plan.back,
                        });
                        self.plan = Some(plan);
                    }
                    Err(Nothing::NotNewer) => {}
                    Err(Nothing::StaleList) if auto => {
                        self.log.line(&format!("nothing to install: the list is older than {LIST_FRESH_DAYS} days"));
                        stale = Some(STALE_LIST.to_string());
                    }
                    Err(n) if auto => {
                        self.log.line(&format!("nothing to install: {n:?}"));
                        // Said in the status too, where the node can't see it:
                        // the newest release's refusal names it, so the node
                        // says it only while that release is on offer.
                        if self.skipped.is_none() {
                            self.skipped = n.skipped();
                            if matches!(n, Nothing::NotAllowed(_)) {
                                self.skipped_for = a.latest.as_ref().map(|r| r.version.clone());
                            }
                        }
                    }
                    Err(_) => {}
                }
                self.feed = Some(feed);
            }
        }
        // On probation, only a switch read as off ends it: a file this run
        // can't read says nothing of it, and nothing installs meanwhile.
        if unread && matches!(self.kept.machine.phase, sm::Phase::Probation { .. }) {
            auto = true;
            candidate = None;
        }
        if !before_install && (candidate.is_some() || !matches!(self.kept.machine.phase, sm::Phase::Idle)) {
            status = self.env.status(self.data);
        }
        // On probation one silent run counts: looked at three times over
        // about two minutes first, so a slow answer isn't silence.
        if matches!(self.kept.machine.phase, sm::Phase::Probation { .. }) {
            for _ in 0..2 {
                if status.is_some() {
                    break;
                }
                for _ in 0..PROBATION_LOOK_PAUSES {
                    self.env.pause();
                }
                status = self.env.status(self.data);
            }
        }
        let mut stopped = stopped_on_file(self.data) == Some(true)
            || (matches!(self.kept.machine.phase, sm::Phase::Probation { .. }) && self.sys.stopped_by_holder());
        let mut gap = gap_of(status.as_ref());
        // The page can stop answering while the node is still signing.
        // Stop is an intent, too. Only count either exception when the
        // node's exclusive lock is free. Open it as any node file, read
        // only, and never create it as the updater. Drop the shared lock
        // at once so the installer can start the node again.
        if candidate.is_some()
            && (before_install || matches!(self.kept.machine.phase, sm::Phase::Idle))
            && (stopped || gap == Gap::Unanswered)
            && !open_node_file(self.data.root(), &self.data.lock()).is_ok_and(|f| f.try_lock_shared().is_ok())
        {
            stopped = false;
            gap = Gap::Wait("The updater waits for a safe time to restart or for the validator to stop.".into());
        }
        self.named = installed.is_some();
        // On probation, the record of the vote it judges.
        let day = self.kept.machine.vote_day();
        let vote = day.and_then(|d| status.as_ref()?.votes.iter().find(|v| v.day == d).cloned()).map(Box::new);
        let node_now = status.as_ref().and_then(|s| s.now);
        if let (Some(t), Some(c)) = (deadline, candidate.as_ref()) {
            if matches!(self.kept.machine.phase, sm::Phase::Probation { .. }) {
                self.log.line(&format!(
                    "6529's list wants this release replaced by {}: {} installs without waiting for this \
                     release's first day's vote",
                    releases::time::format_utc(t),
                    c.version
                ));
            }
        }
        // Taken in by an idle run only.
        self.told = matches!(self.kept.machine.phase, sm::Phase::Idle) && self.sys.finished_as_told();
        Facts {
            now,
            auto,
            installed: installed.unwrap_or_else(|| node_api::RELEASE.to_string()),
            installed_file: program_file_of(&self.sys.installed_program()),
            candidate,
            gap,
            answering: status.map(|s| s.release),
            stopped,
            blocked: self.sys.blocked().or(no_page).or(stale).or(full),
            finished_as_told: self.told,
            no_page: page_gone,
            boot: self.env.boot(),
            vote,
            node_now,
            urgent,
        }
    }

    /// A newer signed list can arrive while we watch the new release
    /// or wait for another install. The page may be down, so keep the
    /// verified local copy as the fallback, with the same sequence and
    /// disagreement checks as at the start of the run.
    fn refresh_recovery_policy(&mut self) {
        match self.verified_list() {
            Ok((feed, _)) => self.feed = Some(feed),
            Err(why) => self.log.line(&why),
        }
    }

    /// A write of the last list can fail while the state file keeps
    /// its newer sequence. The older copy then allows no way back.
    fn verified_recovery_list(&self) -> Option<Feed> {
        if self.disputed {
            return None;
        }
        self.feed
            .clone()
            .or_else(|| kept_list(&self.own, self.trust, self.env.now()))
            .filter(|f| f.sequence >= self.kept.floor)
    }

    fn recovery_list(&self) -> Option<Feed> {
        self.verified_recovery_list().filter(|f| releases::assess::fresh_for_install(f, self.env.now()))
    }

    /// Read the original job's list before facts() can take a newer one.
    /// Never recreate a missing record from a list the node supplies later.
    fn remember_repair(&mut self) -> bool {
        use sm::Phase;
        let (old, new, digest) = match &self.kept.machine.phase {
            Phase::Installing { from, to, sha256, .. }
            | Phase::AwaitRestart { from, to, sha256, .. }
            | Phase::Watching { from, to, sha256, .. }
            | Phase::Probation { from, to, sha256, .. }
            | Phase::RollingBack { from, to, sha256, .. }
                if first_release_repair(to, from) =>
            {
                (from, to, sha256)
            }
            _ => {
                self.kept.first_repair = None;
                return true;
            }
        };
        if self.kept.first_repair.is_some() {
            return true;
        }
        let old_list = kept_list(&self.own, self.trust, self.env.now());
        let record = old_list
            .filter(|list| list.sequence >= self.kept.floor)
            .and_then(|list| FirstRepair::recorded(&list, self.sys.install(), old, new, digest));
        self.kept.first_repair = Some(record.unwrap_or(FirstRepair::Closed));
        self.save()
    }

    /// A failed probation or a partial install, never an ordinary watch
    /// failure or a request from the app. Spend the permission durably
    /// before changing the computer, even when the repair itself fails.
    fn take_repair(&mut self, feed: &Feed, old: &str, new: &str, day: u32) -> bool {
        let digest = match &self.kept.machine.phase {
            sm::Phase::Installing { from, to, sha256, .. } if from == old && to == new => sha256,
            sm::Phase::RollingBack { from, to, sha256, late, vote, .. }
                if from == old && to == new && (*late || vote.is_some()) && self.kept.machine.back == sm::Back::Yes =>
            {
                sha256
            }
            _ => return false,
        };
        let Some(record) = FirstRepair::recorded(feed, self.sys.install(), old, new, digest) else { return false };
        if self.kept.first_repair.as_ref() != Some(&record) || !repair_allowed(feed, new, old, day) {
            return false;
        }
        self.kept.first_repair = Some(FirstRepair::Closed);
        self.save()
    }

    /// Resume only this exact installer, from the updater's saved copy or the
    /// node's download. Never keep the half-installed program as a way back.
    fn finish_first_install(&self, ctx: &Ctx<'_>, old: &str, new: &str, digest: &str) -> Result<Installed, String> {
        let file = listed_file(ctx.feed, self.sys.install(), new)
            .filter(|f| f.sha256 == digest && install::safe_name(&f.name))
            .ok_or_else(|| format!("{new}'s installer doesn't match the saved install"))?;
        if !first_release_repair(new, old) || !self.trust.allows_release(new) {
            return Err(format!("this build cannot finish the interrupted install of {new}"));
        }
        let day = u32::try_from(self.env.now() / 86_400).unwrap_or(u32::MAX);
        if !releases::meets_chain_floor(new, day) {
            return Err(format!(
                "{new} no longer follows the chain. Verify and run a current installer from 6529.io/validator."
            ));
        }
        let copy = |src| copy_checked(src, &self.own.join("repair"), &file.name, file.size, digest);
        let checked = std::fs::File::open(self.own.join("work").join(&file.name))
            .map_err(|_| "no saved installer".to_string())
            .and_then(copy)
            .or_else(|_| {
                open_node_file(self.data.root(), &install::dir(self.data.root()).join(&file.name))
                    .map_err(|_| format!("{new}'s download is missing"))
                    .and_then(copy)
            })?;
        let result = self.sys.check_release(&checked, new).and_then(|()| {
            (ctx.check_launch)(new)
                .map_err(|why| format!("{why} Run the current verified installer from 6529.io/validator."))?;
            Ok(self.sys.install_file(ctx, &checked, old, new))
        });
        let _ = std::fs::remove_file(checked);
        result
    }

    /// A cut after the installer started can leave no whole release. Use
    /// the previous one exactly once. If it isn't available, finish the
    /// recorded install. Keep the journal until a whole release is named.
    fn repair_partial(&mut self, old: &str, new: &str, digest: &str) {
        // A partial program cannot fetch a fresh list. Both possible
        // installers are bound to the original job, even after 30 days.
        if let Err(why) = self.sys.lock_installs(&self.log, true) {
            self.log.line(&format!("repair waits for the other install to finish ({why})"));
            return;
        }
        self.refresh_recovery_policy();
        let Some(feed) = self.verified_recovery_list() else {
            self.sys.unlock_installs();
            self.log.line("Repair needs a verified list. Use the verified repair installer.");
            return;
        };
        let day = u32::try_from(self.env.now() / 86_400).unwrap_or(u32::MAX);
        let (sys, expect) = (self.sys, [old, new]);
        let still = || !installed_other(sys, &feed, &expect);
        if still() && !self.installed_is(&feed, old) && !self.installed_is(&feed, new) {
            if self.take_repair(&feed, old, new, day) {
                self.log.line(&format!("the install of {new} was cut short. Putting the saved {old} back once."));
                let check = |v: &str| self.launch(&feed, v, Launch::GoBack(new));
                let ctx = Ctx {
                    data: self.data,
                    own: &self.own,
                    feed: &feed,
                    log: &self.log,
                    still: &still,
                    check_launch: &check,
                };
                if let Err(e) = self.sys.roll_back(&ctx, old) {
                    if e == sm::RESTART_TO_GO_BACK {
                        self.sys.unlock_installs();
                        self.kept.machine.phase = sm::Phase::AwaitBack {
                            from: old.into(),
                            to: new.into(),
                            sha256: digest.into(),
                            at: self.env.now(),
                            late: false,
                            vote: None,
                        };
                        self.log.line(&format!("Windows finishes putting {old} back at the next restart."));
                        return;
                    }
                    self.log.line(&format!("{old} couldn't be put back ({e})"));
                }
            }
            if still() && !self.installed_is(&feed, old) && !self.installed_is(&feed, new) {
                let check = |v: &str| self.launch(&feed, v, Launch::FinishFirst);
                let ctx = Ctx {
                    data: self.data,
                    own: &self.own,
                    feed: &feed,
                    log: &self.log,
                    still: &still,
                    check_launch: &check,
                };
                let outcome = self.finish_first_install(&ctx, old, new, digest);
                self.log.line(&format!("finishing the install of {new} after the interruption: {outcome:?}"));
                if matches!(outcome, Ok(Installed::Restart)) {
                    self.kept.machine.phase = sm::Phase::AwaitRestart {
                        from: old.into(),
                        to: new.into(),
                        sha256: digest.into(),
                        at: self.env.now(),
                    };
                }
            }
        }
        self.sys.unlock_installs();
        if self.installed_is(&feed, old) {
            self.kept.machine.phase = sm::Phase::Idle;
            self.kept.machine.back = sm::Back::default();
            self.kept.machine.tries = None;
            self.kept.machine.refused =
                Some(sm::Refused { version: new.into(), sha256: digest.into(), why: sm::Why::RolledBack });
            self.kept.unnamed_runs = 0;
            self.log.line(&format!("{old} is back after the interrupted install. Install the next verified release."));
        } else if !self.installed_is(&feed, new) {
            self.log.line("The install is still incomplete. Run the verified repair installer.");
        }
    }

    /// The way back from `leaving` to `to`, with every check a way back
    /// has: no other release installed by hand, before or after the lock
    /// on installs. The latest verified list and the current day's floor
    /// must still allow it ([`crate::update::may_go_back`]), with no release
    /// between the two. Then config.toml goes back as the older release left
    /// it; then the system's way back ([`System::roll_back_config`]). The
    /// machine's [`sm::Effect::RollBack`] and the holder's Go back asked
    /// through the app go back only through here. The result, and whether
    /// config.toml went back.
    fn go_back_guarded(&mut self, to: &str, leaving: &str) -> (Result<(), String>, bool) {
        if self.recovery_list().is_some_and(|f| self.installed_other(&f, &[leaving, to])) {
            return (Err(sm::BY_HAND.into()), false);
        }
        if let Err(why) = self.sys.lock_installs(&self.log, true) {
            self.log.line(&format!("going back without the lock on installs: {why}"));
        }
        self.refresh_recovery_policy();
        let outcome = self.go_back_after_wait(to, leaving);
        self.sys.unlock_installs();
        outcome
    }

    fn go_back_after_wait(&mut self, to: &str, leaving: &str) -> (Result<(), String>, bool) {
        let day = u32::try_from(self.env.now() / 86_400).unwrap_or(u32::MAX);
        let recovery = self.recovery_list();
        // Installed meanwhile by hand: neither the release being
        // left nor the one to go back to (whose files a way back cut
        // short may have put back already).
        let other = |u: &Self, feed: &Feed| u.installed_other(feed, &[leaving, to]);
        let mut settings_back = false;
        let result = match &recovery {
            Some(feed) if other(self, feed) => Err(sm::BY_HAND.into()),
            Some(feed) if !self.trust.allows_release(to) && !self.take_repair(feed, to, leaving, day) => {
                let why = format!("{}. Repair it with this release's verified installer", build_refusal(to));
                self.log.line(&why);
                Err(why)
            }
            Some(feed)
                if self.trust.allows_release(to) && !crate::update::may_go_back(feed, to, leaving, day, true) =>
            {
                self.log.line(&format!("6529's release list doesn't allow going back to {to}"));
                Err(sm::NOT_ALLOWED.into())
            }
            Some(feed) if between(feed, to, leaving) => {
                self.log.line(&format!("releases came out between {to} and {leaving}: it doesn't go back"));
                Err(sm::BETWEEN.into())
            }
            Some(feed) => {
                // The settings as the release gone back to left
                // them, before it starts or reads them.
                match self.config_back(to, feed) {
                    Err(e) if e == CANT_PUT_BACK => Err(sm::SETTINGS_CHANGED.into()),
                    Err(e) => Err(format!("config.toml couldn't be put back ({e})")),
                    Ok(plan) => {
                        settings_back = plan.is_some();
                        let expect = [leaving, to];
                        let still = || !installed_other(self.sys, feed, &expect);
                        let check = |v: &str| {
                            let action = if v == leaving { Launch::Restore } else { Launch::GoBack(leaving) };
                            self.launch(feed, v, action)
                        };
                        let ctx = Ctx {
                            data: self.data,
                            own: &self.own,
                            feed,
                            log: &self.log,
                            still: &still,
                            check_launch: &check,
                        };
                        let config = plan.as_ref().map(|p| (p.kept.as_slice(), p.owner));
                        let r = self.sys.roll_back_config(&ctx, to, config);
                        // Not gone back, and the kept settings
                        // still in place: back as they were, for
                        // the newer release or one the holder
                        // installed meanwhile. Never over the
                        // older one.
                        if let (Err(e), Some(b)) = (&r, &plan) {
                            let now = read_node_file(self.data.root(), &self.data.config(), CONFIG_MAX).ok();
                            if e != sm::RESTART_TO_GO_BACK
                                && !self.installed_is(feed, to)
                                && now.as_deref() == Some(b.kept.as_slice())
                            {
                                if let Some(bytes) = &b.now {
                                    let undone = self.sys.put_config(self.data.root(), bytes, b.owner);
                                    self.log.line(&format!(
                                        "the way back failed; config.toml as it was before it: {}",
                                        if undone.is_ok() { "written back" } else { "couldn't be written back" }
                                    ));
                                }
                            }
                        }
                        if let Err(e) = &r {
                            if self.sys.install() == Install::Windows
                                && e != sm::RESTART_TO_GO_BACK
                                && e != sm::BY_HAND
                                && e != sm::FILE_LEFT
                                && e != sm::NO_INSTALLER_KEPT
                                && !self.installed_is(feed, leaving)
                            {
                                self.log.line(&format!("Going back to {to} failed ({e}). {}", sm::REPAIR_NOW));
                                return (Err(sm::REPAIR_NOW.into()), settings_back);
                            }
                        }
                        r
                    }
                }
            }
            None => Err("no recent release list at the last verified number or above".into()),
        };
        (result, settings_back)
    }

    /// The holder's Go back on Windows across a version drop, asked through
    /// the app and the node ([`install::GO_BACK_FILE`]), done here in the
    /// shell, outside the machine (its proofs cover the way backs it asks
    /// for), only while it is idle, and only through the machine's own guard
    /// ([`Updater::go_back_guarded`]). The file gives only `to`: `from` must
    /// be `installed`, read this run, and the rest is checked again here
    /// ([`Updater::asked_now`]). Each request is handled once, by its id, in
    /// [`GO_BACK_HANDLED`] in the updater's own folder, written before
    /// anything changes. Each request read gets a result line, refused or
    /// done. The updater never removes the request: the node owns it.
    /// Whether a way back ran: the program may be another file since.
    fn asked_back(&mut self, installed: &str) -> bool {
        self.settle_asked(installed);
        // Before the request is read: only a Windows that opens it with no
        // link followed.
        if self.sys.asked_back_refusal().is_some() {
            return false;
        }
        let path = install::dir(self.data.root()).join(install::GO_BACK_FILE);
        if std::fs::symlink_metadata(&path).is_err() {
            return false;
        }
        let now = self.env.now();
        let mut handled = read_handled(&self.own);
        let read = read_node_file(self.data.root(), &path, install::GO_BACK_MAX);
        // A request it can't read or parse is known by its bytes' SHA-256.
        let (key, asked) = match read {
            Ok(b) => {
                let key = format!("sha256:{}", releases::hex(&<sha2::Sha256 as sha2::Digest>::digest(&b)));
                match install::BackAsked::parse(&b) {
                    Ok(a) => (a.id.clone(), Ok(a)),
                    Err(e) => (key, Err(format!("its file isn't a request ({e})"))),
                }
            }
            Err(e) => {
                ("unreadable".to_string(), Err(format!("its file can't be read as the validator's ({})", io_words(&e))))
            }
        };
        if handled.seen(&key) {
            return false;
        }
        let refusal = match &asked {
            Err(why) => Some(why.clone()),
            Ok(a) => self
                .request_refusal(a, installed, now, &handled)
                .or_else(|| self.asked_now(&a.to, installed, now).err().map(|w| w.why)),
        };
        let (from, to) = asked.as_ref().map_or((String::new(), String::new()), |a| (a.from.clone(), a.to.clone()));
        // The program before: another file after the way back means it
        // changed the computer.
        let program = program_now(&self.sys.installed_program());
        handled.add(HandledOne {
            key: key.clone(),
            from,
            to: to.clone(),
            outcome: if refusal.is_some() { REFUSED } else { GOING_BACK }.into(),
            at: now,
            program: program.clone(),
            settings: false,
        });
        // Never acted on unless its handling is on record first.
        if let Err(e) = write_whole(&self.own, GO_BACK_HANDLED, &handled.bytes()) {
            self.log.line(&format!(
                "the Go back asked through the app waits: its record couldn't be written ({})",
                io_words(&e)
            ));
            return false;
        }
        if let Some(why) = refusal {
            self.log.line(&format!("the Go back asked through the app ({key}) isn't done: {why}"));
            if asked.is_ok() {
                self.asked_result(sm::Outcome::Failed, &to, installed, asked_back_refused_line(&to, &why));
            }
            return false;
        }
        self.log
            .line(&format!("the holder asked through the app ({key}) to go back from {installed} to {to}: going back"));
        // Whatever comes of it, the program installed after it is no hand
        // install: the machine's record of the program goes (as step does
        // before its own way back).
        self.kept.machine.installed_seen_file = None;
        self.save();
        let (result, settings_back) = self.go_back_guarded(&to, installed);
        let changed = program_now(&self.sys.installed_program()) != program;
        let outcome = match &result {
            Ok(()) => WENT_BACK,
            Err(e) if e == sm::RESTART_TO_GO_BACK => RESTART,
            // Nothing of the updater's ran: another release installed by
            // hand, or no installer that puts the newer release back.
            Err(e) if e == sm::BY_HAND || e == sm::NO_INSTALLER_KEPT => UNCHANGED,
            // The newer release was uninstalled, and a file of it stayed,
            // or it was installed again.
            Err(e) if e == sm::FILE_LEFT || changed => FAILED,
            Err(_) => UNCHANGED,
        };
        if let Some(r) = handled.requests.iter_mut().rev().find(|r| r.key == key) {
            r.outcome = outcome.into();
            r.settings = settings_back;
        }
        if let Err(e) = write_whole(&self.own, GO_BACK_HANDLED, &handled.bytes()) {
            self.log.line(&format!("{GO_BACK_HANDLED} couldn't be written ({})", io_words(&e)));
        }
        if [WENT_BACK, RESTART].contains(&outcome) {
            self.refuse_left(installed);
        }
        let leaving = installed.to_string();
        let (o, line) = match &result {
            Ok(()) => {
                let line = asked_back_line(&to, &leaving);
                // config.toml put back as `to` left it: said, as the
                // machine's own way back says it.
                let line = if settings_back { format!("{line} {}", sm::settings_back_line(&leaving)) } else { line };
                (sm::Outcome::RolledBack, line)
            }
            Err(e) if e == sm::RESTART_TO_GO_BACK => (sm::Outcome::RolledBack, asked_back_restart_line(&to, &leaving)),
            Err(e) if e == sm::NO_INSTALLER_KEPT => (sm::Outcome::Failed, asked_back_cant_line(&to, &leaving)),
            Err(e) if e == sm::BY_HAND => (sm::Outcome::Failed, asked_back_refused_line(&to, e)),
            Err(e) if e == sm::FILE_LEFT => (sm::Outcome::Failed, sm::file_left_line(&to, &leaving)),
            Err(e) if e == sm::REPAIR_NOW => (sm::Outcome::Failed, sm::REPAIR_NOW.into()),
            Err(e) => (sm::Outcome::Failed, asked_back_failed_line(&to, &leaving, e)),
        };
        self.asked_result(o, &to, &leaving, line);
        true
    }

    /// The release left by the holder's Go back, refused by hand, so it
    /// isn't installed again by itself; the holder's own install lifts it,
    /// as after any Go back. A refusal of a newer release stays, as the
    /// machine keeps it (`service_sm::auto`, the release seen and gone).
    fn refuse_left(&mut self, left: &str) {
        let m = &mut self.kept.machine;
        let newer_kept = m.refused.as_ref().is_some_and(|r| {
            r.version == left || matches!((Version::parse(left), Version::parse(&r.version)), (Ok(l), Ok(k)) if l < k)
        });
        if !newer_kept {
            let sha256 =
                m.installed_last.as_ref().filter(|r| r.version == left).map(|r| r.sha256.clone()).unwrap_or_default();
            m.refused = Some(sm::Refused { version: left.to_string(), sha256, why: sm::Why::ByHand });
        }
        self.save();
    }

    /// The result of a Go back the holder asked through the app, `to` from
    /// `leaving`, at this moment, for the page.
    fn asked_result(&mut self, outcome: sm::Outcome, to: &str, leaving: &str, line: String) {
        self.log.line(&line);
        let r = UpdaterResult {
            format: UPDATER_FORMAT,
            outcome,
            from: to.into(),
            to: leaving.into(),
            at_unix: self.env.now(),
            line,
            asked: true,
        };
        self.write_json(install::UPDATER_RESULT_FILE, &r);
    }

    /// A Go back asked through the app that a run left under way (cut
    /// short, or for Windows to finish at a restart): its result, once the
    /// release installed says how it ended, within [`ASKED_OPEN`]. Back on
    /// the release it left, it failed: for good when the program changed
    /// (always after a restart, which follows an uninstall), else with
    /// nothing changed.
    fn settle_asked(&mut self, installed: &str) {
        let mut handled = read_handled(&self.own);
        let open: Vec<HandledOne> = handled.requests.iter().filter(|r| r.open()).cloned().collect();
        let now = self.env.now();
        let mut changed = false;
        for r in open {
            if r.at.saturating_add(ASKED_OPEN) < now {
                // Another release's install later says nothing of it.
                handled.set_outcome(&r.key, ENDED);
                self.log.line(&format!(
                    "the Go back asked through the app ({}) from {} to {} was under way for two days: how it ended \
                     isn't known",
                    r.key, r.from, r.to
                ));
                changed = true;
            } else if installed == r.to {
                handled.set_outcome(&r.key, WENT_BACK);
                self.refuse_left(&r.from);
                let line = asked_back_line(&r.to, &r.from);
                let line = if r.settings { format!("{line} {}", sm::settings_back_line(&r.from)) } else { line };
                self.asked_result(sm::Outcome::RolledBack, &r.to, &r.from, line);
                changed = true;
            } else if installed == r.from {
                // Windows' restart since: only then did it finish, or not.
                let restarted = self.env.boot() > r.at.saturating_add(sm::CLOCK_SLACK);
                if r.outcome == RESTART && !restarted {
                    continue;
                }
                let same = r.outcome == GOING_BACK && program_now(&self.sys.installed_program()) == r.program;
                handled.set_outcome(&r.key, if same { UNCHANGED } else { FAILED });
                let why = if r.outcome == RESTART {
                    "Windows didn't finish it at the restart"
                } else {
                    "the updater's run was cut short"
                };
                let mut line = asked_back_failed_line(&r.to, &r.from, why);
                // What the finish at this run's start did (the machine is
                // idle: no way back of its own waits for it).
                if matches!(self.kept.machine.phase, sm::Phase::Idle) {
                    if let Some((back_to, note)) = self.sys.take_back_note() {
                        if back_to == r.to {
                            line = format!("{line} {note}");
                        }
                    }
                }
                self.asked_result(sm::Outcome::Failed, &r.to, &r.from, line);
                changed = true;
            }
        }
        if changed {
            if let Err(e) = write_whole(&self.own, GO_BACK_HANDLED, &handled.bytes()) {
                self.log.line(&format!("{GO_BACK_HANDLED} couldn't be written ({})", io_words(&e)));
            }
        }
    }

    /// Why the request `a` itself isn't taken, if so: asked over the release
    /// installed, within the day and after its install, a release that
    /// doesn't install over it, and a pair not tried lately, nor failed for
    /// good.
    fn request_refusal(&self, a: &install::BackAsked, installed: &str, now: u64, handled: &Handled) -> Option<String> {
        if a.from != installed {
            return Some(format!("it was asked over {}, and {installed} is installed", a.from));
        }
        if a.asked_unix > now + 300 {
            return Some("its time is ahead of this computer's clock".into());
        }
        if a.asked_unix.saturating_add(install::GO_BACK_FRESH_SECS) < now {
            return Some("it was asked more than a day ago".into());
        }
        match self.sys.installed_since() {
            None => return Some(format!("when {installed} was installed can't be read")),
            Some(since) if a.asked_unix < since => {
                return Some(format!(
                    "it was asked before {installed} was installed or last changed, about {}",
                    when_utc(since)
                ))
            }
            Some(_) => {}
        }
        if install::installs_over(&a.to, installed) {
            return Some(format!("{} installs over {installed}: the app goes back to it itself", a.to));
        }
        handled.pair_blocks(installed, &a.to, now).map(|w| w.why)
    }

    /// Waiting for the install to finish or the list to change cannot lift the build's minimum.
    fn back_below_minimum(&self, to: &str) -> Option<AskedWait> {
        if self.trust.allows_release(to) {
            return None;
        }
        let why = build_refusal(to);
        Some(AskedWait { opens: format!("Go back is off because {why}."), why })
    }

    /// Whether the updater takes a Go back to `to` from `installed` now, as
    /// the holder asks it: on a Windows that opens the node's files with no
    /// link followed, while it is idle, with a list published within
    /// [`ASKED_LIST_FRESH`] that names `to` and its installer and allows
    /// the way back (the pure checks of [`Updater::go_back_guarded`]); the
    /// installers themselves are the system's ([`System::back_ready`]).
    fn asked_now(&mut self, to: &str, installed: &str, now: u64) -> Result<(), AskedWait> {
        if let Some(wait) = self.back_below_minimum(to) {
            return Err(wait);
        }
        let by_hand = |why: String| AskedWait { opens: asked_back_by_hand_line(to, installed), why };
        if let Some(why) = self.sys.asked_back_refusal() {
            return Err(by_hand(why));
        }
        let busy = |why: &str, opens: &str| Err(AskedWait { why: why.into(), opens: opens.into() });
        match &self.kept.machine.phase {
            sm::Phase::Idle => {}
            // `until` is the latest the check ends.
            sm::Phase::Probation { until, .. } => {
                return Err(AskedWait {
                    why: format!("the updater was still checking {installed}"),
                    opens: format!(
                        "Go back opens when the updater has finished checking {installed}, by about {}.",
                        when_utc(*until)
                    ),
                });
            }
            sm::Phase::AwaitRestart { .. } => {
                return busy(
                    "Windows finishes an install at its next restart",
                    "Go back opens once Windows has restarted and the updater has finished installing.",
                );
            }
            sm::Phase::AwaitBack { .. } => {
                return busy(
                    "Windows finishes going back at its next restart",
                    "Go back opens once Windows has restarted and the updater has finished going back.",
                );
            }
            sm::Phase::RollingBack { .. } => {
                return busy("the updater was going back", "Go back opens once the updater has finished going back.");
            }
            _ => {
                return busy("the updater was installing", "Go back opens once the updater has finished installing.");
            }
        }
        let recovery = self.recovery_list();
        let newer_list = |why: &str| AskedWait {
            why: why.into(),
            opens: "Go back opens once 6529 publishes a newer release list.".into(),
        };
        let Some(feed) = &recovery else { return Err(newer_list("no recent list of 6529's is verified here")) };
        let published = releases::time::parse_utc(&feed.published).unwrap_or(0);
        if published.saturating_add(ASKED_LIST_FRESH) < now {
            return Err(newer_list("6529's release list was published more than two days ago"));
        }
        let listed = feed.releases.iter().find(|r| r.version == to).and_then(|r| {
            let files: Vec<UpdateFile> = r
                .files
                .iter()
                .map(|f| UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
                .collect();
            Install::Windows.pick(&files).cloned()
        });
        let day = u32::try_from(now / 86_400).unwrap_or(u32::MAX);
        if listed.is_none()
            || !crate::update::may_go_back(feed, to, installed, day, true)
            || between(feed, to, installed)
        {
            let why = format!("6529's release list doesn't allow going back to {to}");
            return Err(AskedWait { opens: format!("{why}."), why });
        }
        Ok(())
    }

    /// What the updater tells the node about the holder's Go back across a
    /// version drop: the release it takes one to now, or that release and
    /// the line that says when Go back opens, or how to go back by hand,
    /// with every check a request gets but its own. Nothing when it holds
    /// no such way back.
    fn back_offer(&mut self) -> (Option<String>, Option<install::BackWaits>) {
        let (Some(feed), Some(installed)) = (self.feed.clone(), self.installed.clone()) else { return (None, None) };
        let ctx = Ctx {
            data: self.data,
            own: &self.own,
            feed: &feed,
            log: &self.log,
            still: &|| true,
            check_launch: &no_launch,
        };
        let Some(to) = self.sys.back_ready(&ctx, &installed) else { return (None, None) };
        let now = self.env.now();
        // A permanent refusal takes precedence over a temporary wait.
        let mut wait =
            self.back_below_minimum(&to).or_else(|| read_handled(&self.own).pair_blocks(&installed, &to, now));
        if wait.is_none() && self.sys.installed_since().is_none() {
            let why = format!("when {installed} was installed can't be read");
            wait = Some(AskedWait { why, opens: asked_back_by_hand_line(&to, &installed) });
        }
        if wait.is_none() {
            wait = self.asked_now(&to, &installed, now).err();
        }
        match wait {
            None => (Some(to), None),
            Some(w) => (None, Some(install::BackWaits { to, line: w.opens })),
        }
    }

    /// The run's first event; `None` when the installed release can't be
    /// named (no list verifies) while something is under way: nothing
    /// changes this run, as a name built in could pass for a hand install.
    fn tick(&mut self) -> Option<Event> {
        if !self.remember_repair() {
            return None;
        }
        let mut f = self.facts(false);
        // A release before the updater, put back by hand (Go back to it):
        // its installer leaves the updater's schedule in place, and nothing
        // it downloads is the updater's to install. The updater takes
        // itself off and does nothing else: no install, no way back, no
        // status.
        if self.named && before_the_updater(&f.installed) {
            self.log.line(&format!(
                "{} is installed, a release before the automatic updater ({}): the updater takes itself off this \
                 computer and does nothing else",
                f.installed,
                crate::update::FIRST_AUTO
            ));
            for l in self.sys.remove_self() {
                self.log.line(&l);
            }
            return None;
        }
        // The holder's Go back, asked through the app: after it ran, the
        // machine reads the program again, and sees the release before
        // installed, as after any Go back by hand, and refuses the one left.
        if self.named && self.asked_back(&f.installed) {
            f = self.facts(false);
        }
        self.installed = self.named.then(|| f.installed.clone());
        self.unanswered = f.gap == Gap::Unanswered && !f.stopped;
        if self.named || matches!(self.kept.machine.phase, sm::Phase::Idle) {
            self.kept.unnamed_runs = 0;
            return Some(Event::Tick(f));
        }
        self.kept.unnamed_runs = self.kept.unnamed_runs.saturating_add(1);
        let boundary = matches!(&self.kept.machine.phase, sm::Phase::Installing { from, to, .. }
            if first_release_repair(to, from));
        if self.kept.unnamed_runs >= MAX_UNNAMED_RUNS && !boundary {
            self.log
                .line("the installed release couldn't be named from 6529's list for a day: starting again from idle");
            self.kept.machine.phase = sm::Phase::Idle;
            self.kept.unnamed_runs = 0;
            return Some(Event::Tick(f));
        }
        self.log.line("the installed release can't be named from 6529's list");
        // An install cut short (dpkg unpacking) leaves a program its
        // release.json doesn't vouch for: the release before, whole in the
        // way back, goes back in place, and the next run names it. A whole
        // release no list names is a hand install: never the updater's to
        // put files back over, nor to install over again.
        if let sm::Phase::Installing { from, to, sha256, .. } = &self.kept.machine.phase {
            let (from, to, sha256) = (from.clone(), to.clone(), sha256.clone());
            let (_, kind) =
                crate::software::software_id_of(&self.sys.installed_program(), crate::software::target(), "");
            if kind == crate::software::Kind::Release {
                self.log.line(&format!(
                    "a whole release no list names is installed, by hand: nothing goes back, and {to} isn't installed \
                     again"
                ));
                let m = &mut self.kept.machine;
                m.phase = sm::Phase::Idle;
                m.back = sm::Back::default();
                m.tries = None;
                m.refused = Some(sm::Refused { version: to, sha256, why: sm::Why::ByHand });
                self.kept.unnamed_runs = 0;
            } else if boundary {
                self.repair_partial(&from, &to, &sha256);
            } else {
                if let Err(why) = self.sys.lock_installs(&self.log, true) {
                    self.log.line(&format!("going back without the lock on installs: {why}"));
                }
                self.refresh_recovery_policy();
                if let Some(feed) = self.recovery_list().filter(|feed| {
                    let day = u32::try_from(self.env.now() / 86_400).unwrap_or(u32::MAX);
                    self.trust.allows_release(&from)
                        && crate::update::may_go_back(feed, &from, &to, day, true)
                        && !between(feed, &from, &to)
                }) {
                    self.log.line(&format!("an install was cut short: {from} goes back in place"));
                    let (sys, expect) = (self.sys, [from.as_str(), to.as_str()]);
                    let still = || !installed_other(sys, &feed, &expect);
                    let check = |v: &str| self.launch(&feed, v, Launch::GoBack(&to));
                    let ctx = Ctx {
                        data: self.data,
                        own: &self.own,
                        feed: &feed,
                        log: &self.log,
                        still: &still,
                        check_launch: &check,
                    };
                    if let Err(e) = self.sys.roll_back(&ctx, &from) {
                        self.log.line(&format!("{from} couldn't be put back: {e}"));
                    }
                } else {
                    self.log.line(&format!("The incomplete install can't go back to {from}. Run the current verified installer from 6529.io/validator."));
                }
                self.sys.unlock_installs();
            }
        }
        self.save();
        // The page still sees the updater run, saying what it said.
        if let Ok(b) = std::fs::read(self.own.join(install::UPDATER_STATUS_FILE)) {
            if let Ok(mut s) = UpdaterStatus::parse(&b) {
                s.ran_unix = self.env.now();
                // Nothing offers the holder's Go back from a release this
                // run couldn't name.
                s.back_ready = None;
                s.back_waits = None;
                self.write_json(install::UPDATER_STATUS_FILE, &s);
            }
        }
        None
    }

    /// Steps the machine through `first` and every event its effects give.
    fn drive(&mut self, first: Event) {
        let mut next = Some(first);
        while let Some(e) = next.take() {
            // A full disk met by the copy (not counted) or by the installer
            // (a counted try).
            let full = match &e {
                Event::Installed { result: Installed::Later(w), .. } if w == DISK_FULL => Some(false),
                Event::Installed { result: Installed::RetryAfterRun(w), .. } if w == DISK_FULL => Some(true),
                _ => None,
            };
            let (n, fx) = sm::step(&self.kept.machine, e);
            self.kept.machine = n;
            // Said for an hour, and nothing is tried again until then; not
            // after the release's last try, which refused it: nothing follows.
            if let Some(counted) = full {
                let last = counted && self.kept.machine.tries.is_none();
                self.kept.disk_full_at = (!last).then(|| self.env.now());
            }
            // The state is kept before anything changes the computer, so a
            // run cut short goes on from it: unkept, nothing is installed,
            // watched or put back this run.
            if !self.save() {
                for f in fx {
                    if matches!(f, sm::Effect::Status { .. } | sm::Effect::Result { .. } | sm::Effect::Log(_)) {
                        let _ = self.effect(f);
                    }
                }
                self.log.line("nothing more this run: its state couldn't be kept");
                return;
            }
            // Kept: not said again, and gone before anything this run does
            // could leave the install unfinished again.
            if std::mem::take(&mut self.told) {
                self.sys.forget_finished();
            }
            for f in fx {
                if let Some(e) = self.effect(f) {
                    next = Some(e);
                }
            }
            if next.is_none()
                && matches!(self.kept.machine.phase, sm::Phase::Watching { .. } | sm::Phase::Checking { .. })
            {
                self.env.pause();
                next = Some(self.sample());
            }
        }
    }

    fn sample(&self) -> Event {
        let s = self.env.status(self.data);
        Event::Sample(Sample {
            now: self.now(),
            run: s.as_ref().and_then(|_| self.env.run(self.data)),
            version: s.map(|s| s.release),
            stopped: stopped_on_file(self.data) == Some(true) || self.sys.left_stopped(),
        })
    }

    fn effect(&mut self, f: sm::Effect) -> Option<Event> {
        match f {
            sm::Effect::Status { shown, waiting_for, blocked, checking } => {
                let (back_ready, back_waits) = self.back_offer();
                let s = UpdaterStatus {
                    format: UPDATER_FORMAT,
                    updater: node_api::RELEASE.into(),
                    ran_unix: self.env.now(),
                    shown,
                    waiting_for,
                    blocked,
                    refused: self.kept.machine.refused.clone(),
                    back_ready,
                    back_waits,
                    checking,
                    skipped: self.skipped.clone(),
                    skipped_for: self.skipped_for.clone(),
                };
                self.write_json(install::UPDATER_STATUS_FILE, &s);
                None
            }
            sm::Effect::Install { to } => Some(self.install(&to)),
            sm::Effect::Watch => Some(self.sample()),
            sm::Effect::RollBack { to } => {
                // The release being left, and this run's list: going back
                // only where Go back may go (not unsafe, not below a floor).
                let leaving = match &self.kept.machine.phase {
                    sm::Phase::RollingBack { to, .. } => to.clone(),
                    _ => node_api::RELEASE.to_string(),
                };
                let (result, settings_back) = self.go_back_guarded(&to, &leaving);
                if settings_back && result.is_ok() {
                    self.kept.settings_back = Some(leaving.clone());
                }
                match &result {
                    Err(e) if e == sm::RESTART_TO_GO_BACK => {}
                    Err(e) => self.log.line(&format!("going back to {to} failed: {e}")),
                    Ok(()) => {}
                }
                Some(Event::RolledBack { now: self.now(), result })
            }
            sm::Effect::Result { outcome, from, to, mut line } => {
                if let Some(v) = self.kept.settings_back.take() {
                    if v == to && outcome == sm::Outcome::RolledBack {
                        line = format!("{line} {}", sm::settings_back_line(&to));
                    }
                    self.save();
                }
                // Only into that way back's result: back on the release it
                // names (an install that worked is back on none).
                if let Some((back_to, note)) = self.sys.take_back_note() {
                    if back_to == from && outcome != sm::Outcome::Updated {
                        line = format!("{line} {note}");
                    }
                }
                self.log.line(&line);
                let r = UpdaterResult {
                    format: UPDATER_FORMAT,
                    outcome,
                    from,
                    to,
                    at_unix: self.env.now(),
                    line,
                    asked: false,
                };
                self.write_json(install::UPDATER_RESULT_FILE, &r);
                None
            }
            sm::Effect::Log(line) => {
                self.log.line(&line);
                None
            }
        }
    }

    fn write_json<T: Serialize>(&self, name: &str, v: &T) {
        let written = serde_json::to_vec_pretty(v)
            .map_err(std::io::Error::other)
            .and_then(|b| write_whole_as(&self.own, name, &b, true));
        if let Err(e) = written {
            self.log.line(&format!("{name} couldn't be written ({})", io_words(&e)));
        }
    }

    /// Copying the installer and keeping the way back can take long enough
    /// for the holder to switch updates off, a vote to start or the list to
    /// change. Let a later run decide from scratch if the offer changed.
    fn install_if_current(&mut self, copy: &Path, from: &str, plan: &Plan) -> Installed {
        let Some(original) = self.feed.take() else {
            return Installed::Later("the release list couldn't be read again".into());
        };
        let now = self.facts(true);
        if !now.auto
            || now.blocked.is_some()
            || !self.named
            || now.installed != from
            || self.plan.as_ref() != Some(plan)
            || self.feed.as_ref() != Some(&original)
        {
            // Preserve the holder's manual override even if the program
            // changed while the way back was being kept.
            if self.installed_other(&original, &[from]) {
                return Installed::Later(sm::BY_HAND.into());
            }
            return Installed::Later("the settings, release list or download changed during the install checks".into());
        }
        if !now.stopped {
            match now.gap {
                Gap::Safe => {}
                Gap::Wait(why) => return Installed::Later(why),
                Gap::Unanswered if self.unanswered => {}
                Gap::Unanswered => {
                    return Installed::Later("the validator stopped answering during the install checks".into())
                }
            }
        }
        let still = || !self.installed_other(&original, &[from]);
        let check = |v: &str| self.launch(&original, v, if v == from { Launch::Restore } else { Launch::Install });
        let ctx = Ctx {
            data: self.data,
            own: &self.own,
            feed: &original,
            log: &self.log,
            still: &still,
            check_launch: &check,
        };
        self.sys.install_file(&ctx, copy, from, &plan.version)
    }

    /// The install effect: the copy, its checks, the way back, the
    /// installer.
    fn install(&mut self, to: &str) -> Event {
        // A note of an earlier way back whose result never came is of no
        // use to this install's.
        let _ = self.sys.take_back_note();
        let (data, system) = (self.data, self.sys);
        let stopped = || stopped_on_file(data) == Some(true) || system.left_stopped();
        let (Some(plan), Some(feed)) = (self.plan.clone().filter(|p| p.version == to), self.feed.as_ref()) else {
            let result = Installed::Retry("the release to install wasn't found again".into());
            return Event::Installed { now: self.now(), result, stopped: stopped(), installed: None };
        };
        let from = match &self.kept.machine.phase {
            sm::Phase::Installing { from, .. } => from.clone(),
            _ => node_api::RELEASE.to_string(),
        };
        let (sys, expect) = (self.sys, [from.as_str()]);
        let still = || !installed_other(sys, feed, &expect);
        let ctx =
            Ctx { data: self.data, own: &self.own, feed, log: &self.log, still: &still, check_launch: &no_launch };
        let f = &plan.file;
        self.log.line(&format!("installing {to} over {from}: {} ({} bytes, SHA-256 {})", f.name, f.size, f.sha256));
        let copied = open_node_file(self.data.root(), &plan.src)
            .map_err(|e| {
                tracing::debug!("{}: {e}", plan.src.display());
                "the download couldn't be read".to_string()
            })
            .and_then(|src| copy_checked(src, &self.own.join("work"), &f.name, f.size, &f.sha256));
        let full = |why: &str| why == DISK_FULL || why.contains("No space left on device");
        let result = match copied {
            // A full disk: the computer's, never counted against the release.
            Err(why) if full(&why) => Installed::Later(DISK_FULL.into()),
            // The node downloads it again; the next run takes that one.
            Err(why) => Installed::Retry(why),
            Ok(copy) => match self.sys.check_release(&copy, to) {
                Err(why) => Installed::Failed(why),
                // No other install between the way back kept and this one.
                Ok(()) => match self.sys.lock_installs(&self.log, false) {
                    Err(why) => Installed::Later(why),
                    // Another release installed by hand since the run began:
                    // the next run starts from it.
                    Ok(()) if self.installed_other(feed, &[from.as_str()]) => {
                        self.sys.unlock_installs();
                        self.log.line(&format!("another release than {from} was installed meanwhile"));
                        Installed::Later(sm::BY_HAND.into())
                    }
                    Ok(()) => {
                        self.kept.settings_back = None;
                        self.keep_config(&from);
                        // Windows' first automatic update may have no earlier
                        // Setup. Once the updater has installed a release, keep
                        // a checked Setup for every return the list permits.
                        let needs_setup = self.sys.install() == Install::Windows
                            && self.kept.machine.installed_last.is_some()
                            && plan.back == sm::Back::Yes;
                        let r = match self.sys.keep_way_back(&ctx, &from) {
                            Err(why) if (self.sys.needs_way_back() || needs_setup) && full(&why) => {
                                self.log.line(&format!("no way back to {from} ({why}): the disk is full"));
                                Installed::Later(DISK_FULL.into())
                            }
                            Err(why) if needs_setup => {
                                self.log.line(&format!("no way back to {from}: {why}"));
                                self.skipped = Some(format!(
                                    "The updater can't keep a checked installer of {from} to go back to. \
                                     Install {to} by hand from 6529.io/validator or wait for the next check."
                                ));
                                self.skipped_for = Some(to.into());
                                Installed::Later("the previous installer isn't available".into())
                            }
                            Err(why) if self.sys.needs_way_back() => {
                                self.log.line(&format!("no way back to {from} ({why}): it installs at a later run"));
                                Installed::Retry(format!("the release before couldn't be kept to go back to ({why})"))
                            }
                            Err(why) => {
                                self.log.line(&format!("no way back to {from}: {why}"));
                                self.install_if_current(&copy, &from, &plan)
                            }
                            Ok(()) => self.install_if_current(&copy, &from, &plan),
                        };
                        self.sys.unlock_installs();
                        r
                    }
                },
            },
        };
        self.log.line(&format!("the installer ended: {result:?}"));
        // What is installed now, by the program's software ID: an installer
        // that says it failed may have left the new release in place.
        let installed = self
            .feed
            .as_ref()
            .and_then(|f| [to, from.as_str()].into_iter().find(|v| self.installed_is(f, v)))
            .map(str::to_string);
        Event::Installed { now: self.now(), result, stopped: stopped(), installed }
    }
}

#[cfg(test)]
mod tests;
#[cfg(all(test, windows))]
mod windows_durability;
