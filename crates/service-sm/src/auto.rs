//! Automatic updates: the updater's machine (`docs/releases-feed.md`,
//! section 10).
//!
//! The node downloads and checks a new release's file, as Update now does;
//! it installs nothing. The updater is a separate run of the installed
//! release's own program, started by the system every 15 minutes: as SYSTEM
//! on Windows, as root on Linux, as the user on a Mac. On each run it checks
//! everything again, then installs, watches the new release, and goes back
//! when it isn't healthy. This module decides; the updater's shell gathers
//! the facts and carries out the effects, in order. Its state is kept in its
//! own folder, written before each effect, so a run cut short by a restart
//! of the computer goes on at the next one.
//!
//! | Phase | Meaning |
//! | --- | --- |
//! | [`Phase::Idle`] | nothing under way |
//! | [`Phase::Installing`] | the installer runs |
//! | [`Phase::AwaitRestart`] | Windows finishes the install at its next restart |
//! | [`Phase::Watching`] | installed; the new release must answer, with the same run, for [`HEALTHY_SECS`] within [`WATCH_SECS`] |
//! | [`Phase::Probation`] | healthy; until its first day's vote is judged, at least [`PROBATION_SECS`], and its silence watched for [`SILENCE_SECS`]: [`PROBATION_SILENT`] runs in a row with no answer, or a vote that fails for a reason of its own, and it goes back |
//! | [`Phase::RollingBack`] | going back to the release before |
//! | [`Phase::Checking`] | back on the release before: it must answer again before the line says so |
//! | [`Phase::AwaitBack`] | Windows finishes going back at its next restart; the release that failed runs until then |
//!
//! The rules, each a guard against an operational failure:
//!
//! - **Not while the validator has a duty to do.** The node answers "is now
//!   a safe gap?" ([`Gap`]). In 0.1.0-rc.14 its only duty is the day's
//!   vote. The shell checks that the node's lock is free before reporting
//!   [`Gap::Unanswered`] or a Stop for an install. A node that has stayed
//!   down for [`UNANSWERED_SECS`], or one the holder stopped, has no duty.
//! - **Never the same failure twice.** A release that failed or went back
//!   here is refused ([`Refused`]) until the list offers another file.
//! - **Healthy, or back.** [`HEALTHY_SECS`] of answers from the new release
//!   in one run, within [`WATCH_SECS`]; [`MAX_RESTARTS`] restarts, or no
//!   such answers in time, and it goes back. The likeliest failure is a
//!   release that stops later, once the old one is gone: on probation,
//!   [`PROBATION_SILENT`] runs in a row with no answer, and no Stop of the
//!   holder's, send it back too. A newer release offered meanwhile waits
//!   for the probation, so a way back from it lands on a release that was
//!   checked: it installs once the vote passed or the probation's time is
//!   over, the newest by then, or at once when 6529's list makes the update
//!   urgent or its deadline for the release installed is near
//!   ([`Facts::urgent`]).
//! - **The day's vote, its one duty.** The probation lasts until the first
//!   vote after the install is judged ([`Vote`]): at least
//!   [`PROBATION_SECS`], and until a run after that day's result is final.
//!   The vote's times are the node's, and so is the clock they are
//!   compared with. It ends well once the vote is signed, out, and in this
//!   node's certificate at more than two thirds, though silence is watched
//!   until [`SILENCE_SECS`] after the watch. It goes back when the release
//!   didn't sign the day it computed for a reason of its own, when its
//!   result differs from the one more than two thirds signed, or when the
//!   window closed with nothing computed while it ran with the day's data
//!   here. That window is judged once the day's result is final, even
//!   after the probation's end (a late window), when two silent runs in a
//!   row still send it back: a compute that hangs, or crashes, is the
//!   release's own. A day the holder paused or stopped, no key, a signing
//!   record that is tried again, the network's split, Ethereum or the clock
//!   say nothing of the release: time ends those.
//! - **Never back across a change of records.** Two adjacent releases read
//!   each other's records; two further apart may not. So the updater goes
//!   back only to an adjacent release: no release in the list between the
//!   two ([`Candidate::back`]). Otherwise it says so and stays.
//! - **One plain line afterwards** ([`Effect::Result`]).
//!
//! The checks of the list, the file and its signature are the shell's,
//! before a release becomes a [`Candidate`]: the machine only sees a release
//! that passed them.

use serde::{Deserialize, Serialize};

/// How long the updater watches a new release before it goes back.
pub const WATCH_SECS: u64 = 10 * 60;

/// How long the new release must answer, in one run, to be healthy.
pub const HEALTHY_SECS: u64 = 2 * 60;

/// Restarts of the new release while it is watched that count as not
/// healthy.
pub const MAX_RESTARTS: u32 = 3;

/// How long the node may not answer before the updater takes it that no
/// duty is left to protect.
pub const UNANSWERED_SECS: u64 = 60 * 60;

/// Tries at one release that end in a passing failure (another install
/// running, the computer restarted half way) before it is refused.
pub const MAX_TRIES: u32 = 3;

/// How long a new release stays on probation after the watch, at least: it
/// lasts until a run after its vote's result is final, if that is later.
/// The window of that vote opens 45 minutes to 24 hours after the install,
/// as an install waits for the day's vote. Past both, a window that closes
/// with nothing computed, while it ran with the day's data here, is still
/// judged once that day's result is final.
pub const PROBATION_SECS: u64 = 30 * 60 * 60;

/// Runs of the updater in a row (one each 15 minutes) without an answer from
/// the new release that send it back while on probation.
pub const PROBATION_SILENT: u32 = 2;

/// How long before the window closes the day's data must be here for a
/// window that closed with nothing computed to count against the release:
/// the least time a late window leaves to compute and sign.
pub const COMPUTE_SECS: u64 = 60 * 60;

/// How long after the watch silence still sends a release back, also once
/// its first day's vote passed: the likeliest failure is a release that
/// stops later.
pub const SILENCE_SECS: u64 = 24 * 60 * 60;

/// The longest gap between two runs on probation that still counts as the
/// validator running throughout: two of the schedule's 15 minutes and a
/// run's own looks. A longer gap means the computer was off or asleep.
pub const RUN_GAP_SECS: u64 = 40 * 60;

/// Where the updater is.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
pub enum Phase {
    /// Nothing under way.
    #[default]
    Idle,
    /// The installer of `to` runs, over `from`, since `at`.
    Installing {
        /// The release before.
        from: String,
        /// The release installed.
        to: String,
        /// Its file's SHA-256, as the list gives it.
        sha256: String,
        /// Unix seconds.
        at: u64,
    },
    /// Windows finishes the install of `to` at its next restart.
    AwaitRestart {
        /// The release before.
        from: String,
        /// The release installed.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the installer ended.
        at: u64,
    },
    /// `to` is installed; watched since `at`.
    Watching {
        /// The release before.
        from: String,
        /// The release installed.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the watch began.
        at: u64,
        /// Answering as `to` since then, in run `run`.
        since: Option<u64>,
        /// The run it answers from (`run/api.json`'s mark).
        run: Option<String>,
        /// Runs seen after the first.
        restarts: u32,
    },
    /// Healthy at the watch's end; on probation until its first day's vote
    /// is judged and [`SILENCE_SECS`] have passed, or until `until` when no
    /// day is left to judge then.
    Probation {
        /// The release before.
        from: String,
        /// The release installed.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the probation ends by time (Unix seconds): [`PROBATION_SECS`]
        /// after it began, or a run after its vote's result is final if that
        /// is later; unless a window that closes with nothing computed is
        /// still to be judged.
        until: u64,
        /// Runs in a row without an answer.
        silent: u32,
        /// The cycle whose vote is judged: the first whose window opens
        /// after the install. `None` in a state an updater before this one
        /// wrote, which [`State::vote_day`] reads from `until`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        day: Option<u32>,
        /// Since when (the node's time) the release ran, as the runs saw
        /// it: from the first run that found it answering, until a Stop of
        /// the holder's, a gap of more than [`RUN_GAP_SECS`] between runs,
        /// or a restart of the computer. One run that finds it silent, as
        /// while it restarts, doesn't end it: silence has its own rule.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        up_since: Option<u64>,
        /// When the last run looked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        seen: Option<u64>,
        /// When (the node's time) a run first found the vote's data here
        /// ([`Vote::input`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input_seen: Option<u64>,
        /// When the probation began, at the watch's end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        began: Option<u64>,
        /// The vote passed: only silence is watched now, until
        /// [`SILENCE_SECS`] after the watch.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        passed: bool,
        /// The last record read showed the vote's window closing, or
        /// closed, with nothing computed while the release ran with the
        /// day's data here: past the probation's end, a silent run then
        /// waits for the silence rule.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        hangs: bool,
        /// The last record read showed every key that counts signed, and a
        /// vote that never went out or isn't in this node's certificate:
        /// ended by time, the line says which.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        unsent: Option<Unsent>,
    },
    /// Back on `from`, after going back or after an install that failed and
    /// put it back: it must answer as `from` before the line says it runs.
    Checking {
        /// The release that must run again.
        from: String,
        /// The release that didn't.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the check began.
        at: u64,
        /// Answering as `from` since then, in run `run`.
        since: Option<u64>,
        /// The run it answers from.
        run: Option<String>,
        /// What it came to, once `from` runs.
        outcome: Outcome,
        /// The line then.
        line: String,
        /// The line when the holder stops the validator meanwhile, if it
        /// differs: nothing runs then to check.
        #[serde(default)]
        if_stopped: Option<String>,
    },
    /// Windows finishes going back from `to` to `from` at its next restart:
    /// `to` runs until then.
    AwaitBack {
        /// The release Windows puts back.
        from: String,
        /// The release that wasn't healthy, running until the restart.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the way back's installer ended.
        at: u64,
        /// It stopped answering on probation, after it had run well.
        #[serde(default)]
        late: bool,
        /// What its first day's vote showed, when that sent it back.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vote: Option<Fault>,
    },
    /// Going back from `to` to `from`.
    RollingBack {
        /// The release to go back to.
        from: String,
        /// The release that wasn't healthy.
        to: String,
        /// Its file's SHA-256.
        sha256: String,
        /// When the way back began.
        at: u64,
        /// Why, in the line's words.
        why: String,
        /// It stopped answering on probation, after it had run well.
        #[serde(default)]
        late: bool,
        /// What its first day's vote showed, when that sends it back.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vote: Option<Fault>,
    },
}

/// A first day's vote signed that couldn't be judged, as the line says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Unsent {
    /// A vote never went out.
    NotSent,
    /// Every vote went out, and this node's certificate for the day doesn't
    /// hold one.
    NotInCertificate,
}

/// What a new release's first day's vote showed that sends it back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Fault {
    /// It computed the day and didn't sign it, for a reason of its own: the
    /// two TDH programs got different results, its result didn't match its
    /// input, or its signing record refused.
    NotSigned,
    /// The window closed with nothing computed, while it ran with the day's
    /// data here.
    NotComputed,
    /// Its result differs from the one a certificate of more than two
    /// thirds of the weight holds.
    OtherRoot,
}

/// Why a key of this validator didn't sign the day, as far as probation
/// tells the reasons apart. The node's codes map to it in
/// `node_api::install::miss_of`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss {
    /// The two TDH programs got different results, or one of them gave none
    /// on the day's data (`DUAL_RUN_MISMATCH`): the release's own.
    Mismatch,
    /// Its result didn't match its input (`INPUT_INVALID`): the release's
    /// own when it computed a result. With none, a server's answers that
    /// didn't pass the checks.
    Invalid,
    /// The key's signing record refused or failed (`SIGNER_STATE`): the
    /// release's own only when the node refused the day for good
    /// ([`Vote::signer_refused`]).
    Signer,
    /// The holder paused signing (`PAUSED`).
    Paused,
    /// No authorization counts the key that day (`NOT_GRANTED`,
    /// `BEFORE_GRANT`, `EXCLUDED`).
    NotGranted,
    /// The window closed before it signed (`WINDOW_CLOSED`, `BEHIND`): the
    /// day's record says whose that is.
    Missed,
    /// Anything else: the clock, Ethereum, the history, a code this release
    /// doesn't know. Never the release's.
    Other,
}

/// What a key of this validator did in the vote's cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyVote {
    /// Not decided yet.
    Pending,
    /// Signed.
    Signed {
        /// Its vote went out.
        published: bool,
        /// This node's certificate for the day holds it.
        in_certificate: bool,
    },
    /// Not signed, and why.
    NotSigned(Miss),
}

/// The day's vote as the node's status records it (`cycles`): what the
/// probation judges.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vote {
    /// The cycle.
    pub day: u32,
    /// When its window closes (Unix seconds), later for a late window.
    pub closes: u64,
    /// When the day's result is final: 30 minutes after the close.
    pub final_at: u64,
    /// The day's data is here to compute: the node no longer waits for
    /// Ethereum or the history (`finalized_unix` is set).
    pub input: bool,
    /// When this validator computed the day; `None`: not yet.
    pub computed_at: Option<u64>,
    /// The result it computed (the cycle root).
    pub root: Option<String>,
    /// The day's own reason for not signing.
    pub not_signed: Option<Miss>,
    /// Each key of this validator.
    pub keys: Vec<KeyVote>,
    /// The holder paused signing.
    pub paused: bool,
    /// The results a certificate this node checked holds at more than two
    /// thirds of the weight.
    pub agreed: Vec<String>,
    /// The node's own computation of the day gave no result: its TDH
    /// programs erred on the day's data, which the record's reason
    /// (INPUT_INVALID) doesn't tell apart from a server's bad answers.
    pub compute_failed: bool,
    /// The node raised its signing record's refusal for the day for good
    /// (`SIGNER_STATE` at its first level): a second result for the day, or
    /// a key the record doesn't know. A record that was busy or couldn't be
    /// written (a full disk) is tried again, at a lower level, and isn't it.
    pub signer_refused: bool,
}

/// The release on probation, checked through its first day's vote, and
/// about when that vote is judged (Unix seconds): when the day's result is
/// final, or the probation's end if sooner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checking {
    /// The release.
    pub version: String,
    /// About when.
    pub at_unix: u64,
}

/// A release that failed or went back here: not tried again while the list
/// offers this very file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refused {
    /// The release.
    pub version: String,
    /// Its file's SHA-256.
    pub sha256: String,
    /// Why.
    #[serde(default)]
    pub why: Why,
}

/// Why a release is refused.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Why {
    /// It couldn't be installed, or ran badly where it couldn't go back.
    #[default]
    Failed,
    /// It ran badly, and the updater went back from it.
    RolledBack,
    /// The holder went back from it, or installed another release, by hand.
    ByHand,
    /// The release installed now was installed again by hand (its program
    /// another file since the last run): what the holder meant can't be
    /// told, so newer releases don't install by themselves until one is
    /// installed by hand (Update now).
    Reinstalled,
}

/// Whether going back from a release to the one installed before it is
/// allowed, and if not, why.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Back {
    /// Adjacent, and 6529's list allows it.
    Yes,
    /// Other releases came out between the two: they may keep records the
    /// older one can't read.
    #[default]
    Between,
    /// 6529's list no longer allows the older one (unsafe, below its
    /// minimum or the chain's floor).
    NotAllowed,
}

/// The updater's state, kept in its folder.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    /// Where it is.
    #[serde(flatten)]
    pub phase: Phase,
    /// The release refused, if any.
    #[serde(default)]
    pub refused: Option<Refused>,
    /// Since when the node hasn't answered (Unix seconds), while a release
    /// waits.
    #[serde(default)]
    pub unanswered_since: Option<u64>,
    /// The release tried, and its passing failures so far.
    #[serde(default)]
    pub tries: Option<(String, u32)>,
    /// Whether the release under way may go back to the one before it
    /// ([`Candidate::back`]).
    #[serde(default)]
    pub back: Back,
    /// The release installed at the last idle run: one installed by any
    /// means and then left by hand is not put back.
    #[serde(default)]
    pub installed_seen: Option<String>,
    /// The release this updater installed last, once it ran well: a holder
    /// who went back from it by hand isn't overruled.
    #[serde(default)]
    pub installed_last: Option<Refused>,
    /// The installed program as a file ([`Facts::installed_file`]) at the
    /// last idle run; cleared when the updater changes it itself.
    #[serde(default)]
    pub installed_seen_file: Option<String>,
    /// The release whose program was found replaced between two runs while
    /// it stayed installed: something was installed by hand and left
    /// again. Until another release is installed, no newer one installs by
    /// itself over it.
    #[serde(default)]
    pub replaced_on: Option<String>,
}

impl State {
    /// The cycle whose vote the probation judges, while on probation: the
    /// shell gives the machine that day's record ([`Facts::vote`]).
    pub fn vote_day(&self) -> Option<u32> {
        match &self.phase {
            Phase::Probation { day, began, until, .. } => Some(probation_of(*day, *began, *until).0),
            _ => None,
        }
    }
}

/// How long the probation of an updater before this one lasted, which
/// wrote no vote day: its start was this long before its `until`.
const PROBATION_SECS_BEFORE: u64 = 24 * 60 * 60;

/// The vote's day, when the probation began, and its end by time. A state
/// an updater before this one wrote has no day: its probation began
/// [`PROBATION_SECS_BEFORE`] before its end, so its vote is the first cycle
/// after that, and it lasts as this one's does ([`probation_until`]).
fn probation_of(day: Option<u32>, began: Option<u64>, until: u64) -> (u32, u64, u64) {
    match (day, began) {
        (Some(d), Some(b)) => (d, b, until),
        (Some(d), None) => (d, until.saturating_sub(PROBATION_SECS), until),
        (None, _) => {
            let began = until.saturating_sub(PROBATION_SECS_BEFORE);
            let day = first_vote_after(began);
            (day, began, probation_until(began, day))
        }
    }
}

/// The end by time of a probation that began at `began`, its vote cycle
/// `day`'s: [`PROBATION_SECS`] after it began, or a run after that day's
/// result is final if that is later.
fn probation_until(began: u64, day: u32) -> u64 {
    // `began` is the updater's clock and `final_of` the node's: they differ
    // by the clock's error alone, which an end by time can bear, as every
    // judgement of the vote itself is on the node's clock.
    began.saturating_add(PROBATION_SECS).max(final_of(day) + RUN_GAP_SECS)
}

/// The first cycle whose window opens after `t`: cycle N's opens at
/// N × 86,400.
fn first_vote_after(t: u64) -> u32 {
    u32::try_from(t / 86_400 + 1).unwrap_or(u32::MAX)
}

/// When cycle `day`'s result is final in a window on time: 19:30 UTC.
fn final_of(day: u32) -> u64 {
    u64::from(day) * 86_400 + 19 * 3_600 + 30 * 60
}

/// A release the shell checked and would install: the newest the signed
/// list offers this install, newer than the installed one, not listed
/// unsafe, at or above every floor; its file downloaded by the node and
/// checked again on the updater's own copy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Candidate {
    /// The release.
    pub version: String,
    /// Its file's SHA-256, as the list gives it.
    pub sha256: String,
    /// Whether going back from this release to the installed one is allowed:
    /// no release in the list between them (so the installed one reads this
    /// one's records), and the list still allows the installed one.
    pub back: Back,
}

/// The node's answer to "is now a safe gap?".
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Gap {
    /// Nothing to do now: a restart costs nothing.
    Safe,
    /// A duty is near: wait. Why, as one plain sentence ("It installs once
    /// the day's vote is sent.").
    Wait(String),
    /// The node doesn't answer and the shell found its lock free.
    Unanswered,
}

/// What the shell found on a run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    /// Unix seconds.
    pub now: u64,
    /// `[update] auto` and `[update] check` both on.
    pub auto: bool,
    /// The release installed now.
    pub installed: String,
    /// The installed program as a file (its size and times, and on Unix
    /// its device and inode): another file means it was replaced.
    pub installed_file: Option<String>,
    /// What to install, if anything.
    pub candidate: Option<Candidate>,
    /// The node's answer.
    pub gap: Gap,
    /// The release the node answers as; `None` when it doesn't answer.
    pub answering: Option<String>,
    /// The holder's Stop is on file: the validator stays stopped, and has no
    /// duty.
    pub stopped: bool,
    /// The updater can't install here, and this line says what to do (a Mac
    /// account that can't replace the app).
    pub blocked: Option<String>,
    /// Going back left the system's install of this release unfinished,
    /// the line in `blocked` said how to finish it, and it is finished
    /// now: its program, another file since, was installed as that line
    /// said, not by hand (Linux: `dpkg -i` of the release gone back to).
    pub finished_as_told: bool,
    /// The validator runs without its page on this computer: the updater
    /// can't ask it anything, so its silence says nothing (`blocked` says
    /// what to do).
    pub no_page: bool,
    /// When the computer last started (Unix seconds); 0 when the system
    /// can't say.
    pub boot: u64,
    /// On probation, the record of the vote it judges
    /// ([`State::vote_day`]), from the node's answer; `None` when the node
    /// doesn't answer or holds no record of that day.
    pub vote: Option<Box<Vote>>,
    /// The node's own time (its status's `now_unix`), when it answers: the
    /// clock its records keep, which the vote's times are compared with.
    pub node_now: Option<u64>,
    /// 6529's list doesn't let a newer release wait out a probation: the
    /// update is urgent (the release installed is listed unsafe, or a newer
    /// release marked urgent is offered: the list's verdict,
    /// `service_sm::update::Verdict::Urgent`), or the list's deadline for
    /// the release installed is near (the updater's shell,
    /// `validator::updater::deadline_opens`). The Lean model takes it as
    /// given (`Run.urgent`).
    pub urgent: bool,
}

/// How an installer ended.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Installed {
    /// Installed.
    Done,
    /// Windows finishes it at its next restart.
    Restart,
    /// It didn't run, or stopped, for a passing reason; nothing changed.
    Retry(String),
    /// It ran and stopped for a reason that can pass (a full disk; on
    /// Windows, an exit code a passing cause gives, such as 1603), and the
    /// release before is back: tried again at the next run as
    /// [`Installed::Retry`], but the last try checks the release before.
    RetryAfterRun(String),
    /// Another install held the system's installer: tried again at the
    /// next run, never counted as a failure.
    Later(String),
    /// It failed, and the release before couldn't be put back either: the
    /// holder must install by hand.
    Broken(String),
    /// It failed; the release before is still installed.
    Failed(String),
}

/// One look at the validator while the new release is watched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sample {
    /// Unix seconds.
    pub now: u64,
    /// The release it answers as, when it answers.
    pub version: Option<String>,
    /// Its run (`run/api.json`'s mark), when it answers.
    pub run: Option<String>,
    /// It stays stopped: the holder's Stop is on file, or the system left
    /// it stopped as it was before the install.
    pub stopped: bool,
}

/// What happens to the updater.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// A run of the updater begins.
    Tick(Facts),
    /// The installer ended.
    Installed {
        /// Unix seconds.
        now: u64,
        /// How.
        result: Installed,
        /// It stays stopped: the holder's Stop is on file, or the system
        /// left it stopped as it was before the install.
        stopped: bool,
        /// The release installed then, as the shell names it by its
        /// program's software ID: the one installed, the one before, or
        /// `None` when it is neither or can't be told.
        installed: Option<String>,
    },
    /// A look at the new release.
    Sample(Sample),
    /// The way back ended.
    RolledBack {
        /// Unix seconds.
        now: u64,
        /// `Err`: why it failed.
        result: Result<(), String>,
    },
}

/// What the updater's status file says (`AutoView::state` of the node's
/// status reads it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Shown {
    /// Automatic updates are off.
    Off,
    /// Nothing to install.
    Idle,
    /// A release waits for a safe gap.
    Ready,
    /// Installing, watching, or going back.
    Installing,
    /// It can't install here.
    Blocked,
}

/// What an install came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    /// The new release runs.
    Updated,
    /// It wasn't healthy, and the release before is back.
    RolledBack,
    /// It couldn't be installed, or the way back failed.
    Failed,
}

/// What the shell does, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Write the status file.
    Status {
        /// The state shown.
        shown: Shown,
        /// Why a ready release waits, or what Windows waits for.
        waiting_for: Option<String>,
        /// [`Facts::blocked`].
        blocked: Option<String>,
        /// On probation: the release checked through its first day's vote,
        /// and about when.
        checking: Option<Checking>,
    },
    /// Run the installer of the candidate (the copy checked this run).
    Install {
        /// The release.
        to: String,
    },
    /// Look at the validator every few seconds, as [`Event::Sample`]s,
    /// while the phase is [`Phase::Watching`].
    Watch,
    /// Install the release kept from before.
    RollBack {
        /// The release to go back to.
        to: String,
    },
    /// Write the result file: the one line the node shows.
    Result {
        /// What it came to.
        outcome: Outcome,
        /// The release before.
        from: String,
        /// The release installed.
        to: String,
        /// The line.
        line: String,
    },
    /// A line in the updater's log.
    Log(String),
}

/// The line after an update.
pub fn updated_line(to: &str) -> String {
    format!("Updated to {to}.")
}

/// The line after going back.
pub fn rolled_back_line(from: &str, to: &str) -> String {
    format!("{to} didn't run properly, so this validator went back to {from}.")
}

/// The line after an install that failed.
pub fn failed_line(from: &str, to: &str, why: &str) -> String {
    sentence(format!(
        "{to} couldn't be installed: {}. This validator still runs {from}, and installs the next release by itself.",
        reason(why)
    ))
}

/// A line whose reason ends with an ellipsis takes no full stop after it.
fn sentence(line: String) -> String {
    line.replace("\u{2026}. ", "\u{2026} ")
}

/// The line after an install that failed while the holder's Stop was on
/// file: nothing runs to check, so it says what is installed.
pub fn failed_stopped_line(from: &str, to: &str, why: &str) -> String {
    sentence(format!(
        "{to} couldn't be installed: {}. This validator still has {from}, and installs the next release by itself.",
        reason(why)
    ))
}

/// `why` as the middle of a sentence: its first line, without a full stop,
/// its first letter lower case unless the word is a name ("Windows",
/// "SHA-256"). A line longer than 150 characters ends at its last whole
/// word within them, with an ellipsis.
fn reason(why: &str) -> String {
    let first = why.lines().next().unwrap_or("").trim();
    let s = if first.chars().count() > 150 {
        let cut: String = first.chars().take(150).collect();
        // A cut that ends a word keeps it.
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

/// What the updater shows while it goes back, until the release before
/// answers again.
pub fn going_back_line(from: &str, to: &str) -> String {
    format!("Going back to {from}, because {to} didn't run properly.")
}

/// What the updater shows after an install that failed, until the release
/// before answers again.
pub fn checking_line(from: &str, to: &str) -> String {
    format!("Checking that {from} still runs, because {to} couldn't be installed.")
}

/// The line after going back from a release that stopped answering on
/// probation.
pub fn stopped_line(from: &str, to: &str) -> String {
    format!("{to} stopped answering, so this validator went back to {from}.")
}

/// The line after going back from a release that didn't sign its first
/// day's vote, for a reason of its own ([`Fault::NotSigned`],
/// [`Fault::NotComputed`]).
pub fn vote_back_line(from: &str, to: &str) -> String {
    format!("{to} didn't sign the day's result, so this validator went back to {from}.")
}

/// The line after going back from a release whose result for the day
/// differs from the one more than two thirds of the weight signed
/// ([`Fault::OtherRoot`]).
pub fn other_root_line(from: &str, to: &str) -> String {
    format!("{to}'s result for the day differs from the network's, so this validator went back to {from}.")
}

/// The line when time ended the probation of a release that signed its
/// first day's vote, a vote that never went out or that this node's
/// certificate doesn't hold: it couldn't be judged. Not a fault. `stays`:
/// nothing newer installs now, so the release stays.
pub fn unsent_line(to: &str, why: Unsent, stays: bool) -> String {
    let what = match why {
        Unsent::NotSent => format!("{to} signed its first day's vote, but the vote didn't go out"),
        Unsent::NotInCertificate => format!(
            "{to} signed and sent its first day's vote, but this validator's certificate for the day doesn't hold it"
        ),
    };
    let stays = if stays { format!(" {to} stays installed.") } else { String::new() };
    format!("{what}, so this validator couldn't check it.{stays}")
}

/// The line once a release's first day's vote went out, and the network
/// agreed with it: the probation ends.
pub fn vote_passed_line(to: &str) -> String {
    format!("{to} signed its first day's vote, and the network agreed with it.")
}

/// What the updater's status says while it checks the release it installed
/// through its first day's vote, before the time ([`vote_check_line`]).
/// The page says the same, the time in the holder's zone.
pub const VOTE_CHECK: &str = "This validator checks it through its first day's vote, about ";

/// What a release downloaded during a probation waits for, before the
/// release on probation and the time ([`install_wait_line`]). The page says
/// the same, the time in the holder's zone.
pub const INSTALL_WAIT: &str = "It installs once this validator has checked ";

/// What a newer release downloaded during the probation of `on` waits for:
/// `at`, as [`vote_check_line`]'s.
///
/// ```
/// assert_eq!(
///     service_sm::auto::install_wait_line("0.1.0-rc.15", 20_768 * 86_400 + 19 * 3_600 + 30 * 60),
///     "It installs once this validator has checked 0.1.0-rc.15 through its first day's vote, about 19:30 UTC."
/// );
/// ```
pub fn install_wait_line(on: &str, at: u64) -> String {
    format!(
        "{INSTALL_WAIT}{on} through its first day's vote, about {:02}:{:02} UTC.",
        at % 86_400 / 3_600,
        at % 3_600 / 60
    )
}

/// What the updater's status says on probation: `at` is when the day's
/// result is final, or the probation's end if sooner (UTC).
///
/// ```
/// assert_eq!(
///     service_sm::auto::vote_check_line("0.1.0-rc.15", 20_768 * 86_400 + 19 * 3_600 + 30 * 60),
///     "0.1.0-rc.15 is installed. This validator checks it through its first day's vote, about 19:30 UTC."
/// );
/// ```
pub fn vote_check_line(to: &str, at: u64) -> String {
    format!("{to} is installed. {VOTE_CHECK}{:02}:{:02} UTC.", at % 86_400 / 3_600, at % 3_600 / 60)
}

/// The line when going back would cross releases in between, as after a
/// probation that installed the newest release over others: the release
/// it stays on, why it doesn't go back by itself, and the one thing to do.
///
/// ```
/// assert_eq!(
///     service_sm::auto::no_back_line("0.1.0-rc.14", "0.1.0-rc.16"),
///     "0.1.0-rc.16 didn't run properly, and this validator can't go back to 0.1.0-rc.14 by itself: releases came \
///      out between the two, and 0.1.0-rc.14 may not read the records 0.1.0-rc.16 keeps. This computer stays on \
///      0.1.0-rc.16. Install the next release from 6529.io/validator once it's out."
/// );
/// ```
pub fn no_back_line(from: &str, to: &str) -> String {
    format!(
        "{to} didn't run properly, and this validator can't go back to {from} by itself: releases came out between \
         the two, and {from} may not read the records {to} keeps. This computer stays on {to}. Install the next \
         release from 6529.io/validator once it's out."
    )
}

/// [`no_back_line`] when the release's first day's vote sent it back: it
/// still runs, and its updater installs the next release by itself, so the
/// line names the vote and leaves the hand step out.
pub fn no_back_vote_line(from: &str, to: &str, fault: Fault) -> String {
    let what = match fault {
        Fault::OtherRoot => format!("{to}'s result for the day differs from the network's"),
        Fault::NotSigned | Fault::NotComputed => format!("{to} didn't sign the day's result"),
    };
    format!(
        "{what}, and this validator can't go back to {from} by itself: releases came out between the two, and \
         {from} may not read the records {to} keeps. This computer stays on {to}, and installs the next release \
         by itself once it's out."
    )
}

/// The line when going back would land on a release 6529's list no longer
/// allows (unsafe, or below its minimum or the chain's floor).
pub fn not_allowed_line(from: &str, to: &str) -> String {
    format!(
        "{to} didn't run properly, and this validator can't go back to {from}, because 6529's release list no longer \
         allows it. Install the next release from 6529.io/validator once it's out."
    )
}

/// The line after an install that failed and couldn't put the release
/// before back.
pub fn broken_line(from: &str, to: &str, why: &str) -> String {
    sentence(format!(
        "{to} couldn't be installed, and {from} couldn't be put back: {}. Install the newest release from \
         6529.io/validator by hand now.",
        reason(why)
    ))
}

/// The line after a way back that failed.
pub fn back_failed_line(from: &str, to: &str, why: &str) -> String {
    sentence(format!(
        "{to} didn't run properly, and going back to {from} failed: {}. Install the next release from \
         6529.io/validator once it's out.",
        reason(why)
    ))
}

/// What the shell's [`Event::RolledBack`] says when 6529's list no longer
/// allows going back.
pub const NOT_ALLOWED: &str = "not allowed by 6529's release list";

/// Windows could not confirm a working installation after a failed rollback.
pub const REPAIR_NOW: &str =
    "Windows could not confirm the installation. Keep your data folder and run the current verified installer from 6529.io/validator.";

/// What the shell's [`Event::RolledBack`] says when releases came out
/// between the two since the release was installed.
pub const BETWEEN: &str = "releases came out between the two";

/// What the shell's [`Event::RolledBack`] says when, as it was about to go
/// back, the release installed was neither of the two: the holder
/// installed another by hand.
pub const BY_HAND: &str = "another release was installed by hand";

/// What the shell's [`Event::RolledBack`] says when config.toml changed
/// since the install and this system can't put back the copy kept then:
/// the release before may not read the new one.
pub const SETTINGS_CHANGED: &str = "the settings changed since the install";

/// What the shell's [`Event::RolledBack`] says when going back on Windows
/// crosses a version drop and no usable installer of the release installed
/// is kept: the updater needs it to remove that release's Setup.exe entry
/// and to put it back if the release before doesn't install, so nothing
/// changes. The installer of the release before is in [`KEPT_BACK`] then:
/// the way back finds and checks it first.
pub const NO_INSTALLER_KEPT: &str = "no usable installer of the release installed is kept on this computer";

/// What the shell's [`Event::RolledBack`] says when the release before is
/// installed again across a version drop, but Windows kept a program file
/// of the newer one in the install folder (held, put in place at a
/// restart). The release before's installer is still in [`KEPT_BACK`].
pub const FILE_LEFT: &str = "a file of the newer release stayed in the install folder";

/// Where the updater on Windows keeps the installer of the release before
/// (crates/validator/src/updater/windows.rs, `kept_back`). An uninstall by
/// hand removes the whole folder of the updater.
pub const KEPT_BACK: &str = r"%ProgramData%\6529-validator-updater\kept\back";

/// The line when going back needs the holder ([`NO_INSTALLER_KEPT`]): what
/// happened, as the other lines of a way back say it, then the steps, the
/// copy made before the uninstall removes it. Under 150 characters with the
/// longest version names.
pub fn back_by_hand_line(from: &str, to: &str) -> String {
    format!("{to} didn't run properly. Copy {from}'s Setup.exe from {KEPT_BACK}, uninstall {to}, then run the copy.")
}

/// The line when a file of the newer release stayed ([`FILE_LEFT`]): the
/// steps in it, since no Windows install carries a guide. A restart first,
/// so Windows' own pending operations don't delete the file put back.
pub fn file_left_line(from: &str, to: &str) -> String {
    format!(
        "A file of {to} stayed. Restart Windows, copy {from}'s Setup.exe from {KEPT_BACK}, uninstall, run the copy."
    )
}

/// The sentence after a way back's line when config.toml was put back as
/// it was before `to` was installed.
pub fn settings_back_line(to: &str) -> String {
    format!("Settings changed since {to} was installed are back as they were.")
}

/// The line when going back would start the release before on settings it
/// may not read, which this system can't put back ([`SETTINGS_CHANGED`]).
pub fn settings_line(from: &str, to: &str) -> String {
    format!(
        "{to} didn't run properly, and this validator can't go back to {from} by itself, because its settings \
         changed since {to} was installed and {from} refuses settings it doesn't know. Install the next \
         release from 6529.io/validator once it's out."
    )
}

/// The line when the release before didn't answer within the check after an install
/// that failed: the new release never ran.
pub fn failed_not_back_up_line(from: &str, to: &str) -> String {
    format!(
        "{to} couldn't be installed, and {from} didn't answer within 10 minutes after it. If the validator isn't \
         running now, restart this computer, and if it still doesn't start, install the newest release from \
         6529.io/validator."
    )
}

/// The line when the release before didn't answer within the check after going back.
pub fn not_back_up_line(from: &str, to: &str) -> String {
    format!(
        "{to} didn't run properly, and {from} didn't answer within 10 minutes after it. If the validator isn't \
         running now, restart this computer, and if it still doesn't start, install the newest release from \
         6529.io/validator."
    )
}

/// What the shell's [`Event::RolledBack`] says when the installer of the
/// release before has run and Windows puts it in place at its next restart
/// (3010): the new release runs until then.
pub const RESTART_TO_GO_BACK: &str = "Windows finishes going back when it restarts";

/// What the updater shows while Windows finishes going back at its next
/// restart ([`RESTART_TO_GO_BACK`]): the release that failed runs until
/// then. The page and the CLI know it by [`BACK_RESTART_WAIT`].
pub fn back_restart_wait(from: &str) -> String {
    format!("{BACK_RESTART_WAIT}{from}.")
}

/// The start of [`back_restart_wait`]'s line.
pub const BACK_RESTART_WAIT: &str = "Restart Windows to finish going back to ";

/// What waits for a restart of Windows says.
pub const RESTART_WAIT: &str = "Restart Windows to finish installing ";

/// What waits for Windows' restart to finish the install of `to` says. The
/// page, the CLI and the tray take the release from it ([`restart_for`]).
pub fn restart_wait(to: &str) -> String {
    format!("{RESTART_WAIT}{to}.")
}

/// The release a [`restart_wait`] line names, if `w` is one.
pub fn restart_for(w: &str) -> Option<&str> {
    w.strip_prefix(RESTART_WAIT).map(|v| v.trim_end_matches('.'))
}

/// What waits for an unanswering node says.
pub const ANSWER_WAIT: &str = "It installs once the validator answers.";

fn status(shown: Shown, waiting_for: Option<String>, blocked: Option<String>) -> Effect {
    Effect::Status { shown, waiting_for, blocked, checking: None }
}

fn result(outcome: Outcome, from: &str, to: &str, line: String) -> Effect {
    Effect::Result { outcome, from: from.into(), to: to.into(), line }
}

/// The next state, and what the shell does, in order.
pub fn step(s: &State, e: Event) -> (State, Vec<Effect>) {
    let mut n = s.clone();
    let fx = match (&s.phase, e) {
        (Phase::Idle, Event::Tick(f)) => idle(&mut n, f),
        // A run cut short while the installer ran: the computer restarted.
        (Phase::Installing { from, to, sha256, .. }, Event::Tick(f)) => {
            if f.installed == *to {
                watch(&mut n, from, to, sha256, f.now)
            } else if f.installed != *from {
                by_hand(&mut n, from, to, sha256, &f.installed)
            } else {
                n.phase = Phase::Idle;
                let why = "the computer restarted while it installed".to_string();
                passing(&mut n, from, to, sha256, &why, f.now, f.stopped, true)
            }
        }
        (Phase::Installing { from, to, sha256, .. }, Event::Installed { now, result: r, stopped, installed }) => {
            // An installer that ended as a passing failure with the new
            // release in place all the same (its rollback off by policy, or
            // one that failed) installed it: watched as after any install,
            // so it can go back, as the run cut short finds it above.
            let (r, note) = match r {
                Installed::RetryAfterRun(why) if installed.as_deref() == Some(to.as_str()) => {
                    (Installed::Done, Some(why))
                }
                r => (r, None),
            };
            let mut fx: Vec<Effect> = note
                .map(|why| Effect::Log(format!("{to} is in place, though its installer ended so: {why}")))
                .into_iter()
                .collect();
            fx.extend(match r {
                // Stopped by the holder: it stays stopped, so there is nothing
                // to watch, and nothing a watch could judge.
                Installed::Done if stopped => {
                    n.phase = Phase::Idle;
                    n.tries = None;
                    n.installed_last = Some(Refused { version: to.clone(), sha256: sha256.clone(), why: Why::Failed });
                    vec![result(Outcome::Updated, from, to, updated_line(to)), status(Shown::Idle, None, None)]
                }
                Installed::Done => watch(&mut n, from, to, sha256, now),
                Installed::Restart => {
                    n.phase =
                        Phase::AwaitRestart { from: from.clone(), to: to.clone(), sha256: sha256.clone(), at: now };
                    vec![
                        Effect::Log(format!("{to} is installed; Windows finishes it at its next restart")),
                        status(Shown::Installing, Some(restart_wait(to)), None),
                    ]
                }
                Installed::Retry(why) => {
                    n.phase = Phase::Idle;
                    passing(&mut n, from, to, sha256, &why, now, stopped, false)
                }
                Installed::RetryAfterRun(why) => {
                    n.phase = Phase::Idle;
                    passing(&mut n, from, to, sha256, &why, now, stopped, true)
                }
                // The holder installed another release as this one was about
                // to: never installed over it, then or later.
                Installed::Later(why) if why == BY_HAND => by_hand(&mut n, from, to, sha256, "another release"),
                Installed::Later(why) => {
                    n.phase = Phase::Idle;
                    vec![Effect::Log(format!("{to} waits for the next run: {why}")), status(Shown::Ready, None, None)]
                }
                Installed::Broken(why) => {
                    n.phase = Phase::Idle;
                    refuse(&mut n, to, sha256, Why::Failed);
                    vec![
                        result(Outcome::Failed, from, to, broken_line(from, to, &why)),
                        status(Shown::Idle, None, None),
                    ]
                }
                // Stopped by the holder: nothing runs to check.
                Installed::Failed(why) if stopped => {
                    n.phase = Phase::Idle;
                    refuse(&mut n, to, sha256, Why::Failed);
                    let line = failed_stopped_line(from, to, &why);
                    vec![result(Outcome::Failed, from, to, line), status(Shown::Idle, None, None)]
                }
                Installed::Failed(why) => {
                    refuse(&mut n, to, sha256, Why::Failed);
                    failed_check(&mut n, from, to, sha256, now, &why, false)
                }
            });
            fx
        }
        // Windows finishes the install at its next restart. No time limit,
        // as for going back: running Setup.exe again meanwhile changes
        // nothing, and the restart still puts the release in place, then
        // watched. Until then the step to restart stays true.
        (Phase::AwaitRestart { from, to, sha256, at }, Event::Tick(f)) => {
            if f.installed == *to {
                watch(&mut n, from, to, sha256, f.now)
            } else if f.installed != *from {
                by_hand(&mut n, from, to, sha256, &f.installed)
            } else if restarted_since(f.boot, *at) {
                // Windows started again since the installer ended, and the
                // release before is still the one installed: the restart
                // didn't finish it.
                n.phase = Phase::Idle;
                let why = "it wasn't installed after the computer restarted";
                passing(&mut n, from, to, sha256, why, f.now, f.stopped, true)
            } else {
                vec![status(Shown::Installing, Some(restart_wait(to)), None)]
            }
        }
        // Windows finishes going back at its next restart. No time limit: a
        // computer left running for days still goes back when it restarts,
        // and until then the step to restart stays true.
        (Phase::AwaitBack { from, to, sha256, late, at, vote }, Event::Tick(f)) => {
            if f.installed == *from {
                // Gone back: the release before must answer before the line
                // says so.
                let line = back_line(from, to, *late, *vote);
                check(&mut n, from, to, sha256, f.now, Outcome::RolledBack, line, None)
            } else if f.installed != *to {
                // Another release installed by hand: the updater stops
                // waiting for the restart. Turned off, it keeps waiting:
                // Windows still puts the release before back at its
                // restart, and the page says so.
                n.phase = Phase::Idle;
                let mut fx = vec![Effect::Log(format!(
                    "{} is installed: no longer waiting for Windows to go back to {from}",
                    f.installed
                ))];
                fx.extend(idle(&mut n, f));
                fx
            } else if restarted_since(f.boot, *at) {
                // Windows started again since the way back's installer
                // ended, and the release that wasn't healthy is installed:
                // the restart didn't finish going back, or the release
                // before didn't install after it and the newer one was put
                // back (the system's note says which).
                n.phase = Phase::Idle;
                n.back = Back::default();
                refuse(&mut n, to, sha256, Why::Failed);
                let why = format!("{to} was still installed after the computer restarted");
                vec![
                    Effect::Log(format!("going back to {from}: {why}")),
                    result(Outcome::Failed, from, to, back_failed_line(from, to, &why)),
                    status(Shown::Idle, None, None),
                ]
            } else {
                vec![status(Shown::Installing, Some(back_restart_wait(from)), None)]
            }
        }
        // A run cut short while it watched: watch again from now, so a
        // restart of the computer isn't taken for a release that fails.
        (Phase::Watching { from, to, sha256, .. }, Event::Tick(f)) => {
            if f.installed == *to {
                watch(&mut n, from, to, sha256, f.now)
            } else if f.installed == *from {
                // The install didn't hold through the restart: the release
                // before must answer before the line says it runs.
                refuse(&mut n, to, sha256, Why::Failed);
                let why = "it wasn't installed after the computer restarted";
                failed_check(&mut n, from, to, sha256, f.now, why, f.stopped)
            } else {
                // Another release was installed by hand: not the updater's
                // to judge, nor to install over.
                n.phase = Phase::Idle;
                n.back = Back::default();
                refuse(&mut n, to, sha256, Why::ByHand);
                vec![
                    Effect::Log(format!("{} is installed, not {to}: the watch ends", f.installed)),
                    status(Shown::Idle, None, None),
                ]
            }
        }
        (Phase::Watching { from, to, sha256, at, since, run, restarts }, Event::Sample(x)) => {
            if x.stopped {
                n.phase = Phase::Idle;
                n.tries = None;
                n.installed_last = Some(Refused { version: to.clone(), sha256: sha256.clone(), why: Why::Failed });
                return (
                    n,
                    vec![result(Outcome::Updated, from, to, updated_line(to)), status(Shown::Idle, None, None)],
                );
            }
            if x.version.as_deref().is_some_and(|v| v != to && v != from) {
                // Another release, installed by hand meanwhile: the watch
                // ends, and the release it left isn't installed over it.
                n.phase = Phase::Idle;
                n.back = Back::default();
                refuse(&mut n, to, sha256, Why::ByHand);
                return (
                    n,
                    vec![
                        Effect::Log(format!(
                            "the validator answers as {}: the watch ends",
                            x.version.unwrap_or_default()
                        )),
                        status(Shown::Idle, None, None),
                    ],
                );
            }
            let (mut since, mut run, mut restarts) = (*since, run.clone(), *restarts);
            if x.version.as_deref() == Some(to.as_str()) && x.run.is_none() {
                // It answers as the new release, but its run can't be read
                // (run/api.json): nothing to count, either way.
            } else if x.version.as_deref() == Some(to.as_str()) {
                if since.is_none() || (run.is_some() && x.run != run) {
                    if run.is_some() && x.run != run {
                        restarts += 1;
                    }
                    since = Some(x.now);
                    run = x.run.clone();
                }
            } else {
                // Not answering, or not as the new release: not healthy
                // yet. The run is kept, so a new one counts as a restart.
                since = None;
            }
            if restarts >= MAX_RESTARTS {
                let why = format!("it restarted {restarts} times");
                return back(&mut n, from, to, sha256, x.now, why);
            }
            if since.is_some_and(|t| x.now.saturating_sub(t) >= HEALTHY_SECS) {
                let day = first_vote_after(*at);
                let until = probation_until(x.now, day);
                n.phase = Phase::Probation {
                    from: from.clone(),
                    to: to.clone(),
                    sha256: sha256.clone(),
                    until,
                    silent: 0,
                    day: Some(day),
                    // Its first run sets it, on the node's clock.
                    up_since: None,
                    seen: Some(x.now),
                    input_seen: None,
                    began: Some(x.now),
                    passed: false,
                    hangs: false,
                    unsent: None,
                };
                n.tries = None;
                n.installed_last = Some(Refused { version: to.clone(), sha256: sha256.clone(), why: Why::Failed });
                return (
                    n,
                    vec![result(Outcome::Updated, from, to, updated_line(to)), checking_status(to, final_of(day))],
                );
            }
            if x.now.saturating_sub(*at) >= WATCH_SECS {
                let why = format!("it didn't answer properly within {} minutes", WATCH_SECS / 60);
                return back(&mut n, from, to, sha256, x.now, why);
            }
            n.phase = Phase::Watching {
                from: from.clone(),
                to: to.clone(),
                sha256: sha256.clone(),
                at: *at,
                since,
                run,
                restarts,
            };
            Vec::new()
        }
        (
            Phase::Probation {
                from,
                to,
                sha256,
                until,
                silent,
                day,
                up_since,
                seen,
                input_seen,
                began,
                passed,
                hangs,
                unsent,
            },
            Event::Tick(f),
        ) => {
            let (day, began, until) = probation_of(*day, *began, *until);
            if f.installed != *to {
                // The holder went back, or installed another release, by
                // hand: the updater doesn't put this one back.
                n.phase = Phase::Idle;
                n.back = Back::default();
                refuse(&mut n, to, sha256, Why::ByHand);
                return (
                    n,
                    vec![
                        Effect::Log(format!("{} is installed, not {to}: it isn't installed again", f.installed)),
                        status(Shown::Idle, None, None),
                    ],
                );
            }
            // A newer release waits for the probation, so a way back from it
            // lands on a release that was checked. It ends the probation once
            // the vote passed, or at once when 6529's list makes the update
            // urgent (this release listed unsafe, or the newer one urgent).
            // At the probation's end by time, what is still to judge then (a
            // late window, silence) is judged first; time's own ending below
            // installs the newest after.
            let newer = installable(&n, &f);
            let newer_now = newer && (*passed || f.urgent);
            // Automatic updates turned off: the updater stops judging it,
            // as it stops waiting for Windows to go back.
            // Without its page here, its silence says nothing either.
            if newer_now || !f.auto || f.no_page {
                // Ended: by a newer release to install, by automatic updates
                // turned off, or the page gone. This run goes on as any
                // other.
                return over(&mut n, f);
            }
            // A gap between two runs (the computer off or asleep), or a
            // restart of the computer since the run before: the runs no
            // longer follow each other, so the silent count and the time it
            // ran start again.
            let gap = seen.is_none_or(|t| f.now.saturating_sub(t) > RUN_GAP_SECS);
            let booted = seen.is_some_and(|t| restarted_since(f.boot, t));
            let silent = match (&f.answering, f.stopped) {
                // The holder stopped it: silence says nothing.
                (_, true) => 0,
                (Some(v), false) if v == to => 0,
                // Answering as another release: someone went back by hand,
                // and the next run sees it installed.
                (Some(_), false) => 0,
                (None, false) if gap || booted => 1,
                (None, false) => silent + 1,
            };
            // Once the vote passed, only silence is watched, until
            // SILENCE_SECS after the watch.
            if *passed && f.now >= began.saturating_add(SILENCE_SECS) {
                return over(&mut n, f);
            }
            if silent >= PROBATION_SILENT {
                let why = format!("it stopped answering on {silent} runs in a row");
                return back_late(&mut n, from, to, sha256, f.now, why, Late::Silent);
            }
            let stay = |n: &mut State, up_since, input_seen, passed, hangs, unsent| {
                n.phase = Phase::Probation {
                    from: from.clone(),
                    to: to.clone(),
                    sha256: sha256.clone(),
                    until,
                    silent,
                    day: Some(day),
                    up_since,
                    seen: Some(f.now),
                    input_seen,
                    began: Some(began),
                    passed,
                    hangs,
                    unsent,
                };
            };
            if *passed {
                stay(&mut n, *up_since, *input_seen, true, *hangs, *unsent);
                return (n, vec![status(Shown::Idle, None, None)]);
            }
            // The node's own clock, which its records keep: the vote's times
            // and the runs' own are compared on it.
            let node = f.node_now.unwrap_or(f.now);
            // Ran all along, as these runs saw: a Stop, a gap between two
            // runs or a restart of the computer starts it again; one silent
            // run doesn't.
            let up = !f.stopped && f.answering.as_deref() == Some(to.as_str());
            let up_since = match *up_since {
                _ if f.stopped => None,
                _ if gap || booted => up.then_some(node),
                None if up => Some(node),
                since => since,
            };
            // The holder's Stop on file: nothing to judge. A record of
            // another day: not this one's.
            let vote = f.vote.as_ref().filter(|v| v.day == day && !f.stopped);
            // The first run that found the day's data here: the record's
            // own time is the finality Ethereum's servers stamped, which
            // can come hours before the data does.
            let input_seen = input_seen.or_else(|| vote.filter(|v| v.input).map(|_| node));
            let hangs = vote.map_or(*hangs, |v| !excused(v) && hung(v, up_since, input_seen));
            let unsent = vote.map_or(*unsent, |v| never_out(v));
            // Past its end by time, only a window that closes with nothing
            // computed is still judged.
            let verdict = match vote {
                Some(v) if f.now >= until => {
                    if excused(v) || !hung(v, up_since, input_seen) {
                        Verdict::Over
                    } else {
                        missed(v, node, up_since, input_seen)
                    }
                }
                // No record: a Stop ends it by time, as does a day with
                // nothing to judge; while a hang waits, two silent runs in
                // a row send it back (above), as they always do.
                None if f.now >= until => {
                    if !f.stopped && f.answering.is_none() && hangs {
                        Verdict::Wait
                    } else {
                        Verdict::Over
                    }
                }
                Some(v) => judge(v, node, up_since, input_seen),
                None => Verdict::Wait,
            };
            match verdict {
                Verdict::Over => return over_by_time(&mut n, f, from, to, unsent),
                Verdict::Passed => {
                    let mut fx = vec![
                        Effect::Log(format!("{to} signed day {day}'s vote, and the network agreed with it")),
                        result(Outcome::Updated, from, to, vote_passed_line(to)),
                    ];
                    // Its silence is watched on, unless a newer release waits.
                    if newer || f.now >= began.saturating_add(SILENCE_SECS) {
                        let (n, more) = over(&mut n, f);
                        fx.extend(more);
                        return (n, fx);
                    }
                    stay(&mut n, up_since, input_seen, true, hangs, unsent);
                    fx.push(status(Shown::Idle, None, None));
                    return (n, fx);
                }
                Verdict::Back(fault, why) => return back_late(&mut n, from, to, sha256, f.now, why, Late::Vote(fault)),
                Verdict::Wait => {
                    stay(&mut n, up_since, input_seen, false, hangs, unsent);
                    // About when: the day's result final, on the node's
                    // record, a late window's too.
                    let at = vote.map_or(final_of(day), |v| v.final_at);
                    return (n, vec![checking_status(to, at)]);
                }
            }
        }
        // A run cut short while it went back: go back again.
        (Phase::RollingBack { from, to, sha256, .. }, Event::Tick(f)) => {
            if f.installed != *to && f.installed != *from {
                // Another release, installed by hand meanwhile: not the
                // updater's to replace.
                n.phase = Phase::Idle;
                n.back = Back::default();
                refuse(&mut n, to, sha256, Why::ByHand);
                vec![
                    Effect::Log(format!("{} is installed, neither {to} nor {from}: it doesn't go back", f.installed)),
                    status(Shown::Idle, None, None),
                ]
            } else {
                // Again, whole: a way back cut short may have put the files
                // back and not started the validator.
                vec![
                    status(Shown::Installing, Some(going_back_line(from, to)), None),
                    Effect::RollBack { to: from.clone() },
                ]
            }
        }
        (Phase::RollingBack { from, to, sha256, why, late, vote, .. }, Event::RolledBack { now, result: r }) => {
            n.phase = Phase::Idle;
            n.back = Back::default();
            // Windows finishes the way back at its next restart: the release
            // that failed runs until then, and the step to restart stays
            // until the release before is installed again.
            let at_restart = matches!(&r, Err(e) if e == RESTART_TO_GO_BACK);
            refuse(&mut n, to, sha256, if r.is_ok() || at_restart { Why::RolledBack } else { Why::Failed });
            let line = match r {
                Err(_) if at_restart => {
                    n.phase = Phase::AwaitBack {
                        from: from.clone(),
                        to: to.clone(),
                        sha256: sha256.clone(),
                        at: now,
                        late: *late,
                        vote: *vote,
                    };
                    return (
                        n,
                        vec![
                            Effect::Log(format!(
                                "going back to {from}, which Windows finishes when it restarts: {to} {why}"
                            )),
                            status(Shown::Installing, Some(back_restart_wait(from)), None),
                        ],
                    );
                }
                Ok(()) => {
                    let line = back_line(from, to, *late, *vote);
                    let mut fx = vec![Effect::Log(format!("went back to {from}: {to} {why}"))];
                    fx.extend(check(&mut n, from, to, sha256, now, Outcome::RolledBack, line, None));
                    return (n, fx);
                }
                // The holder installed another release meanwhile: not the
                // updater's to replace.
                Err(e) if e == BY_HAND => {
                    refuse(&mut n, to, sha256, Why::ByHand);
                    return (
                        n,
                        vec![
                            Effect::Log(format!("another release was installed by hand: {to} isn't left for {from}")),
                            status(Shown::Idle, None, None),
                        ],
                    );
                }
                Err(e) if e == NOT_ALLOWED => not_allowed_line(from, to),
                Err(e) if e == REPAIR_NOW => REPAIR_NOW.into(),
                Err(e) if e == SETTINGS_CHANGED => settings_line(from, to),
                Err(e) if e == NO_INSTALLER_KEPT => back_by_hand_line(from, to),
                Err(e) if e == FILE_LEFT => file_left_line(from, to),
                Err(e) if e == BETWEEN => {
                    vote.map_or_else(|| no_back_line(from, to), |f| no_back_vote_line(from, to, f))
                }
                Err(e) => back_failed_line(from, to, &e),
            };
            vec![
                Effect::Log(format!("{to} {why}, and going back to {from} failed")),
                result(Outcome::Failed, from, to, line),
                status(Shown::Idle, None, None),
            ]
        }
        // A run cut short while it checked: check again from now.
        (Phase::Checking { from, to, sha256, outcome, line, if_stopped, .. }, Event::Tick(f)) => {
            check(&mut n, from, to, sha256, f.now, *outcome, line.clone(), if_stopped.clone())
        }
        (Phase::Checking { from, to, sha256, at, since, run, outcome, line, if_stopped }, Event::Sample(x)) => {
            let done = |n: &mut State, o: Outcome, l: String| {
                n.phase = Phase::Idle;
                vec![result(o, from, to, l), status(Shown::Idle, None, None)]
            };
            // Stopped by the holder, or another release installed by hand:
            // nothing a check could judge.
            if x.stopped {
                let fx = done(&mut n, *outcome, if_stopped.clone().unwrap_or_else(|| line.clone()));
                return (n, fx);
            }
            if let Some(v) = x.version.as_deref().filter(|v| v != from && v != to) {
                // Another release, installed by hand: neither line is true.
                n.phase = Phase::Idle;
                return (
                    n,
                    vec![
                        Effect::Log(format!("the validator answers as {v}: the check of {from} ends")),
                        status(Shown::Idle, None, None),
                    ],
                );
            }
            let (mut since, mut run) = (*since, run.clone());
            if x.version.as_deref() == Some(from.as_str()) && x.run.is_none() {
                // Its run can't be read: nothing to count, either way.
            } else if x.version.as_deref() == Some(from.as_str()) {
                if since.is_none() || (run.is_some() && x.run != run) {
                    since = Some(x.now);
                    run = x.run.clone();
                }
            } else {
                since = None;
            }
            if since.is_some_and(|t| x.now.saturating_sub(t) >= HEALTHY_SECS) {
                {
                    let fx = done(&mut n, *outcome, line.clone());
                    return (n, fx);
                }
            }
            if x.now.saturating_sub(*at) >= WATCH_SECS {
                // After an install that failed, the new release never ran.
                let l = if *outcome == Outcome::Failed {
                    failed_not_back_up_line(from, to)
                } else {
                    not_back_up_line(from, to)
                };
                let fx = done(&mut n, Outcome::Failed, l);
                return (n, fx);
            }
            n.phase = Phase::Checking {
                from: from.clone(),
                to: to.clone(),
                sha256: sha256.clone(),
                at: *at,
                since,
                run,
                outcome: *outcome,
                line: line.clone(),
                if_stopped: if_stopped.clone(),
            };
            Vec::new()
        }
        // Anything else is out of order: a late answer of a run that ended.
        // Nothing changes.
        (_, Event::Installed { .. } | Event::Sample(_) | Event::RolledBack { .. }) => Vec::new(),
    };
    (n, fx)
}

/// Whether this run would install the candidate, by [`idle`]'s own
/// checks: newer than the one installed, nothing blocking the updater, not
/// refused here, not the release this updater installed last and the
/// holder left, and not over a release installed again by hand.
fn installable(n: &State, f: &Facts) -> bool {
    f.blocked.is_none()
        && f.candidate.as_ref().is_some_and(|c| {
            c.version != f.installed
                && !n.refused.as_ref().is_some_and(|r| refuses(r, &c.version, &c.sha256))
                && !n.installed_last.as_ref().is_some_and(|r| r.version == c.version && r.sha256 == c.sha256)
                && n.replaced_on.as_deref() != Some(f.installed.as_str())
        })
}

/// A run with nothing under way.
fn idle(n: &mut State, f: Facts) -> Vec<Effect> {
    // Seen on every run, on or off: a release left by hand while automatic
    // updates were off isn't put back when they're turned on.
    let seen = n.installed_seen.replace(f.installed.clone());
    let seen_file = std::mem::replace(&mut n.installed_seen_file, f.installed_file.clone());
    let replaced = seen_file.is_some() && f.installed_file.is_some() && seen_file != f.installed_file;
    let mut fx = Vec::new();
    // The same release, its program another file: installed by hand and
    // left again between two runs (or installed again). What the holder
    // meant can't be told, so it counts as on purpose: no newer release
    // installs over it by itself, now or once one is offered.
    if seen.as_deref() != Some(f.installed.as_str()) {
        n.replaced_on = None;
        // Another release installed by hand since (Update now): updates
        // install by themselves again.
        if n.refused.as_ref().is_some_and(|r| r.why == Why::Reinstalled) {
            n.refused = None;
        }
    } else if f.finished_as_told {
        // Installed again as the updater's own line said: not by hand, so
        // newer releases still install by themselves. Also when a run
        // during that install saw the program change first.
        let undone = n.replaced_on.as_deref() == Some(f.installed.as_str());
        if undone {
            n.replaced_on = None;
            if n.refused.as_ref().is_some_and(|r| r.why == Why::Reinstalled) {
                n.refused = None;
            }
        }
        if replaced || undone {
            fx.push(Effect::Log(format!(
                "{} was installed again as the status said, to finish the install going back left unfinished: not \
                 by hand, so newer releases still install by themselves",
                f.installed
            )));
        }
    } else if replaced {
        n.replaced_on = Some(f.installed.clone());
    }
    // A newer release seen here and gone now: the holder went back from it
    // by hand (Go back). Recorded on this run, whatever the switch says and
    // whatever is downloaded, so it isn't installed again: by its file when
    // the updater installed it, else every file of that release.
    // One refusal is kept: a newer release's stays, as it is the one
    // offered first.
    if let Some(left) = seen.filter(|s| older(&f.installed, s)) {
        let newer_kept = n.refused.as_ref().is_some_and(|r| r.version == left || older(&left, &r.version));
        if !newer_kept {
            let sha =
                n.installed_last.as_ref().filter(|r| r.version == left).map(|r| r.sha256.clone()).unwrap_or_default();
            refuse(n, &left, &sha, Why::ByHand);
            fx.push(Effect::Log(format!("{left} was installed here and isn't now: it isn't installed again")));
        }
    }
    if let Some(line) = f.blocked {
        n.unanswered_since = None;
        fx.push(status(Shown::Blocked, None, Some(line)));
        return fx;
    }
    if !f.auto {
        n.unanswered_since = None;
        fx.push(status(Shown::Off, None, None));
        return fx;
    }
    let Some(c) = f.candidate.filter(|c| c.version != f.installed) else {
        n.unanswered_since = None;
        fx.push(status(Shown::Idle, None, None));
        return fx;
    };
    if n.refused.as_ref().is_some_and(|r| refuses(r, &c.version, &c.sha256)) {
        n.unanswered_since = None;
        fx.push(status(Shown::Idle, None, None));
        return fx;
    }
    // The release installed now installed again by hand: what the holder
    // meant can't be told, so it counts as on purpose, under its own true
    // reason. Installing a newer one by hand (Update now) ends it.
    if n.replaced_on.as_deref() == Some(f.installed.as_str()) {
        n.unanswered_since = None;
        refuse(n, &c.version, &c.sha256, Why::Reinstalled);
        fx.push(Effect::Log(format!(
            "{} was installed again by hand here: {} doesn't install by itself until one is installed by hand",
            f.installed, c.version
        )));
        fx.push(status(Shown::Idle, None, None));
        return fx;
    }
    // The release this updater installed last and isn't now: not overruled.
    if n.installed_last.as_ref().is_some_and(|r| r.version == c.version && r.sha256 == c.sha256) {
        n.unanswered_since = None;
        refuse(n, &c.version, &c.sha256, Why::ByHand);
        fx.push(Effect::Log(format!("{} was installed here and isn't now: it isn't installed again", c.version)));
        fx.push(status(Shown::Idle, None, None));
        return fx;
    }
    let go = match (&f.gap, f.stopped) {
        // Stopped by the holder: no duty, and it stays stopped.
        (_, true) | (Gap::Safe, _) => true,
        (Gap::Wait(why), false) => {
            n.unanswered_since = None;
            fx.push(status(Shown::Ready, Some(why.clone()), None));
            return fx;
        }
        (Gap::Unanswered, false) => {
            let since = *n.unanswered_since.get_or_insert(f.now);
            f.now.saturating_sub(since) >= UNANSWERED_SECS
        }
    };
    if !go {
        fx.push(status(Shown::Ready, Some(ANSWER_WAIT.into()), None));
        return fx;
    }
    if f.gap == Gap::Unanswered && !f.stopped {
        fx.push(Effect::Log(format!(
            "the validator hasn't answered for {} minutes, so no duty is left to protect",
            UNANSWERED_SECS / 60
        )));
    }
    n.unanswered_since = None;
    n.back = c.back;
    // The updater changes the program itself from here.
    n.installed_seen_file = None;
    n.phase = Phase::Installing { from: f.installed.clone(), to: c.version.clone(), sha256: c.sha256, at: f.now };
    fx.push(status(Shown::Installing, None, None));
    fx.push(Effect::Install { to: c.version });
    fx
}

/// Back on `from` (going back worked, or a failed install put it back):
/// check it answers before the line says so. Until then the status says
/// what the updater does, so nothing reads as installing `to`.
/// `if_stopped`: the line if the holder stops the validator meanwhile.
#[allow(clippy::too_many_arguments)]
fn check(
    n: &mut State,
    from: &str,
    to: &str,
    sha256: &str,
    now: u64,
    outcome: Outcome,
    line: String,
    if_stopped: Option<String>,
) -> Vec<Effect> {
    let doing = if outcome == Outcome::Failed { checking_line(from, to) } else { going_back_line(from, to) };
    n.phase = Phase::Checking {
        from: from.into(),
        to: to.into(),
        sha256: sha256.into(),
        at: now,
        since: None,
        run: None,
        outcome,
        line,
        if_stopped,
    };
    vec![status(Shown::Installing, Some(doing), None), Effect::Watch]
}

/// An install of `to` that failed for `why`, `from` installed: with the
/// holder's Stop on file nothing runs to check, and the line says what is
/// installed; else `from` must answer before the line says it runs.
fn failed_check(n: &mut State, from: &str, to: &str, sha256: &str, now: u64, why: &str, stopped: bool) -> Vec<Effect> {
    if stopped {
        n.phase = Phase::Idle;
        return vec![
            result(Outcome::Failed, from, to, failed_stopped_line(from, to, why)),
            status(Shown::Idle, None, None),
        ];
    }
    let (line, if_stopped) = (failed_line(from, to, why), failed_stopped_line(from, to, why));
    check(n, from, to, sha256, now, Outcome::Failed, line, Some(if_stopped))
}

/// The probation is over: this run goes on as any other.
fn over(n: &mut State, f: Facts) -> (State, Vec<Effect>) {
    n.phase = Phase::Idle;
    n.back = Back::default();
    let fx = idle(n, f);
    (n.clone(), fx)
}

/// The probation over by time: a vote signed that never went out, or is in
/// no certificate of this node's, couldn't be judged, and the line says so,
/// not as a fault.
fn over_by_time(n: &mut State, f: Facts, from: &str, to: &str, unsent: Option<Unsent>) -> (State, Vec<Effect>) {
    let (n, mut fx) = over(n, f);
    if let Some(why) = unsent {
        // A newer release that installs now: the release doesn't stay.
        let stays = !fx.iter().any(|e| matches!(e, Effect::Install { .. }));
        fx.insert(0, result(Outcome::Updated, from, to, unsent_line(to, why, stays)));
    }
    (n, fx)
}

/// Every key here that counts signed the day, and a vote never went out,
/// or every one went out and this node's certificate doesn't hold one.
fn never_out(v: &Vote) -> Option<Unsent> {
    let keys: Vec<&KeyVote> = v.keys.iter().filter(|k| **k != KeyVote::NotSigned(Miss::NotGranted)).collect();
    let signed = keys.iter().all(|k| matches!(k, KeyVote::Signed { .. }));
    if excused(v) || v.computed_at.is_none() || keys.is_empty() || !signed {
        return None;
    }
    if keys.iter().any(|k| matches!(k, KeyVote::Signed { published: false, .. })) {
        Some(Unsent::NotSent)
    } else if keys.iter().any(|k| matches!(k, KeyVote::Signed { in_certificate: false, .. })) {
        Some(Unsent::NotInCertificate)
    } else {
        None
    }
}

/// What the probation makes of the day's vote at a run.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Signed, out, and in this node's certificate at more than two thirds.
    Passed,
    /// The release's own fault, and why, for the log.
    Back(Fault, String),
    /// Not decided yet, or not the release's to answer for: on until the
    /// vote is judged or the probation's time ends.
    Wait,
    /// The probation's time is over, and no day is left to judge.
    Over,
}

/// A day the release had nothing to answer for: the holder paused signing,
/// or no key here that an authorization counts.
fn excused(v: &Vote) -> bool {
    v.paused
        || v.keys.contains(&KeyVote::NotSigned(Miss::Paused))
        || v.keys.iter().all(|k| *k == KeyVote::NotSigned(Miss::NotGranted))
}

/// Whether `v`'s window closes, or closed, with nothing computed while the
/// release ran with the day's data here: here from `input_seen`, at least
/// [`COMPUTE_SECS`] before the close, the release answering since before
/// then (`up_since`).
fn hung(v: &Vote, up_since: Option<u64>, input_seen: Option<u64>) -> bool {
    // Nothing computed, and the node hasn't settled the day with no result
    // of its own: with nothing computed, any reason the record gives
    // (answers a server sent that didn't pass the checks, a format it
    // doesn't read, a value missing, a day before its history) is the
    // node's word that the day has no result, and it computes nothing more.
    // The node's own computation that gave no result counts all the same
    // ([`Vote::compute_failed`]).
    let none = match v.computed_at {
        None => v.not_signed.is_none() || v.compute_failed,
        Some(c) => c > v.closes,
    };
    none && input_seen.is_some_and(|t| t.saturating_add(COMPUTE_SECS) <= v.closes && up_since.is_some_and(|u| u <= t))
}

/// The day's vote `v` at `now`, the node's time, the release running since
/// `up_since` and the day's data here since `input_seen`, as the
/// probation's runs saw them.
fn judge(v: &Vote, now: u64, up_since: Option<u64>, input_seen: Option<u64>) -> Verdict {
    let day = v.day;
    // A day the holder paused, or no key here that an authorization
    // counts: nothing the release had to sign, so nothing to judge.
    if excused(v) {
        return Verdict::Wait;
    }
    let keys: Vec<KeyVote> = v.keys.iter().copied().filter(|k| *k != KeyVote::NotSigned(Miss::NotGranted)).collect();
    // Held back for a reason of its own: the two TDH programs got different
    // results, or one of them gave none on the day's data (nothing computed
    // then). Final for the day once the record says it.
    let held = |m: Miss| v.not_signed == Some(m) || keys.contains(&KeyVote::NotSigned(m));
    if held(Miss::Mismatch) {
        let why = "the two TDH programs got different results, or one gave none";
        return Verdict::Back(Fault::NotSigned, format!("didn't sign day {day}: {why}"));
    }
    let Some(computed) = v.computed_at else {
        return missed(v, now, up_since, input_seen);
    };
    // Computed, and its result didn't match its input. With nothing
    // computed, the same code is a server's answers that didn't pass the
    // checks: not the release's.
    if held(Miss::Invalid) {
        return Verdict::Back(
            Fault::NotSigned,
            format!("didn't sign day {day}: its result didn't match the day's data"),
        );
    }
    // The signing record refused the day for good. One that was busy or
    // couldn't be written (a full disk) is tried again: not the release's.
    if v.signer_refused && keys.contains(&KeyVote::NotSigned(Miss::Signer)) {
        return Verdict::Back(Fault::NotSigned, format!("didn't sign day {day}: its signing record refused it"));
    }
    // More than two thirds of the weight signed another result.
    if let Some(root) = &v.root {
        if v.agreed.iter().any(|a| a != root) {
            return Verdict::Back(
                Fault::OtherRoot,
                format!("worked out day {day} as {root}, and more than two thirds of the weight signed another result"),
            );
        }
        let all_in = keys.iter().all(|k| *k == KeyVote::Signed { published: true, in_certificate: true });
        if all_in && v.agreed.contains(root) {
            return Verdict::Passed;
        }
    }
    if computed > v.closes {
        return missed(v, now, up_since, input_seen);
    }
    Verdict::Wait
}

/// Nothing computed by the close of `v`'s window: the release's when it ran
/// all along with the day's data here ([`hung`]); judged once the day's
/// result is final. Waiting for Ethereum or the history, off, asleep or
/// stopped by the holder: not the release's.
fn missed(v: &Vote, now: u64, up_since: Option<u64>, input_seen: Option<u64>) -> Verdict {
    if now >= v.final_at && hung(v, up_since, input_seen) {
        return Verdict::Back(
            Fault::NotComputed,
            format!("had day {}'s data an hour or more before its window closed, and computed nothing by then", v.day),
        );
    }
    Verdict::Wait
}

/// The status on probation: what it checks, and about when (`at`).
fn checking_status(to: &str, at: u64) -> Effect {
    Effect::Status {
        shown: Shown::Idle,
        waiting_for: Some(vote_check_line(to, at)),
        blocked: None,
        checking: Some(Checking { version: to.into(), at_unix: at }),
    }
}

/// Installed: watch it from `now`.
fn watch(n: &mut State, from: &str, to: &str, sha256: &str, now: u64) -> Vec<Effect> {
    n.phase = Phase::Watching {
        from: from.into(),
        to: to.into(),
        sha256: sha256.into(),
        at: now,
        since: None,
        run: None,
        restarts: 0,
    };
    vec![status(Shown::Installing, Some(watching_line(to)), None), Effect::Watch]
}

/// What the updater shows while it watches the release it installed, so no
/// screen reads a newer release listed meanwhile as installing.
pub fn watching_line(to: &str) -> String {
    format!("Checking that {to} runs properly.")
}

/// Not healthy: go back.
fn back(n: &mut State, from: &str, to: &str, sha256: &str, now: u64, why: String) -> (State, Vec<Effect>) {
    back_late(n, from, to, sha256, now, why, Late::No)
}

/// What sends a release back on probation, after it ran well.
#[derive(Clone, Copy)]
enum Late {
    /// Not on probation: the watch.
    No,
    /// It stopped answering.
    Silent,
    /// Its first day's vote.
    Vote(Fault),
}

/// The line once the release before answers again, after going back from
/// `to`: `late`, it stopped answering on probation; `vote`, its first
/// day's vote sent it back.
fn back_line(from: &str, to: &str, late: bool, vote: Option<Fault>) -> String {
    match vote {
        Some(Fault::OtherRoot) => other_root_line(from, to),
        Some(Fault::NotSigned | Fault::NotComputed) => vote_back_line(from, to),
        None if late => stopped_line(from, to),
        None => rolled_back_line(from, to),
    }
}

/// Not healthy, or `late` on probation: go back, when going back can't
/// cross a change of records; else stay and say so.
fn back_late(
    n: &mut State,
    from: &str,
    to: &str,
    sha256: &str,
    now: u64,
    why: String,
    late: Late,
) -> (State, Vec<Effect>) {
    if n.back != Back::Yes {
        let line = match (n.back, late) {
            (Back::NotAllowed, _) => not_allowed_line(from, to),
            (_, Late::Vote(fault)) => no_back_vote_line(from, to, fault),
            _ => no_back_line(from, to),
        };
        n.phase = Phase::Idle;
        refuse(n, to, sha256, Why::Failed);
        let fx = vec![
            Effect::Log(format!("{to} {why}; it doesn't go back to {from} ({:?})", n.back)),
            result(Outcome::Failed, from, to, line),
            status(Shown::Idle, None, None),
        ];
        return (n.clone(), fx);
    }
    n.phase = Phase::RollingBack {
        from: from.into(),
        to: to.into(),
        sha256: sha256.into(),
        at: now,
        why: why.clone(),
        late: matches!(late, Late::Silent),
        vote: match late {
            Late::Vote(f) => Some(f),
            Late::No | Late::Silent => None,
        },
    };
    let fx = vec![
        Effect::Log(format!("{to} {why}; going back to {from}")),
        status(Shown::Installing, Some(going_back_line(from, to)), None),
        Effect::RollBack { to: from.into() },
    ];
    (n.clone(), fx)
}

/// A passing failure: tried again at the next run, up to [`MAX_TRIES`];
/// then failed. `ran`: the installer ran this time, so `from` is checked
/// as after any failed install; else nothing touched the validator.
#[allow(clippy::too_many_arguments)]
fn passing(
    n: &mut State,
    from: &str,
    to: &str,
    sha256: &str,
    why: &str,
    now: u64,
    stopped: bool,
    ran: bool,
) -> Vec<Effect> {
    let tries = match &n.tries {
        Some((v, t)) if v == to => t + 1,
        _ => 1,
    };
    if tries >= MAX_TRIES {
        n.tries = None;
        refuse(n, to, sha256, Why::Failed);
        if ran {
            return failed_check(n, from, to, sha256, now, why, stopped);
        }
        n.phase = Phase::Idle;
        let line = if stopped { failed_stopped_line(from, to, why) } else { failed_line(from, to, why) };
        return vec![result(Outcome::Failed, from, to, line), status(Shown::Idle, None, None)];
    }
    n.tries = Some((to.into(), tries));
    vec![
        Effect::Log(format!("{to} didn't install ({why}); trying again at the next run")),
        status(Shown::Ready, None, None),
    ]
}

/// How far the clock may move between the installer's end and a later
/// run (seconds) before a later boot time counts as a restart.
pub const CLOCK_SLACK: u64 = 600;

/// Whether the computer started again after `at`, when the installer
/// ended. The boot time is the clock less the time since the computer
/// started, so a clock set forward moves it on as well: only a boot more
/// than [`CLOCK_SLACK`] after `at` counts. A restart sooner than that,
/// with the release unchanged, keeps the step to restart, which stays
/// true. 0 (the system can't say) never counts.
fn restarted_since(boot: u64, at: u64) -> bool {
    boot > at.saturating_add(CLOCK_SLACK)
}

/// Whether `r` refuses release `version`'s file `sha256`: its own file, or
/// every file of that release when the refusal names none (a release left
/// by hand that the updater didn't install).
pub fn refuses(r: &Refused, version: &str, sha256: &str) -> bool {
    r.version == version && (r.sha256.is_empty() || r.sha256 == sha256)
}

/// Whether release `a` is older than `b`, both as 6529 numbers them
/// (`0.1.0-rc.14`, `0.1.0`, `0.1.1`): the numbers, then a release
/// candidate before its release, then the candidates by number. `false`
/// for a name either can't be read as.
fn older(a: &str, b: &str) -> bool {
    fn key(v: &str) -> Option<([u64; 3], Option<Vec<u64>>)> {
        let (core, pre) = match v.split_once('-') {
            Some((c, p)) => (c, Some(p)),
            None => (v, None),
        };
        let mut n = core.split('.').map(|x| x.parse::<u64>().ok());
        let core = [n.next()??, n.next()??, n.next()??];
        if n.next().is_some() {
            return None;
        }
        let pre = match pre {
            None => None,
            Some(p) => {
                Some(p.split('.').filter(|x| *x != "rc").map(|x| x.parse::<u64>().ok()).collect::<Option<Vec<_>>>()?)
            }
        };
        Some((core, pre))
    }
    match (key(a), key(b)) {
        (Some((ca, pa)), Some((cb, pb))) => match ca.cmp(&cb) {
            std::cmp::Ordering::Equal => match (pa, pb) {
                (Some(x), Some(y)) => x < y,
                (Some(_), None) => true,
                _ => false,
            },
            o => o == std::cmp::Ordering::Less,
        },
        _ => false,
    }
}

/// While `to` installs over `from`, or waits for Windows' restart to finish,
/// a third release is found installed: by hand. Not the updater's to
/// replace: `to` isn't installed again, and nothing goes back, as in the
/// watch and on the way back.
fn by_hand(n: &mut State, from: &str, to: &str, sha256: &str, installed: &str) -> Vec<Effect> {
    n.phase = Phase::Idle;
    n.back = Back::default();
    refuse(n, to, sha256, Why::ByHand);
    vec![
        Effect::Log(format!("{installed} is installed, neither {from} nor {to}: {to} isn't installed again")),
        status(Shown::Idle, None, None),
    ]
}

fn refuse(n: &mut State, version: &str, sha256: &str, why: Why) {
    n.tries = None;
    n.refused = Some(Refused { version: version.into(), sha256: sha256.into(), why });
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "0.1.0-rc.14";
    const B: &str = "0.1.0-rc.15";

    fn facts(now: u64) -> Facts {
        Facts {
            now,
            auto: true,
            installed: A.into(),
            installed_file: None,
            candidate: Some(Candidate { version: B.into(), sha256: "b".repeat(64), back: Back::Yes }),
            gap: Gap::Safe,
            answering: Some(A.into()),
            stopped: false,
            blocked: None,
            finished_as_told: false,
            no_page: false,
            boot: 0,
            vote: None,
            node_now: None,
            urgent: false,
        }
    }

    fn sample(now: u64, version: Option<&str>, run: &str) -> Event {
        Event::Sample(Sample { now, version: version.map(Into::into), run: Some(run.into()), stopped: false })
    }

    /// Answers as `v` from `t` until a check or a watch ends; its effects.
    fn answer_as(mut s: State, v: &str, t: u64) -> (State, Vec<Effect>) {
        let mut last = Vec::new();
        for k in 0..=(HEALTHY_SECS / 10 + 1) {
            let (n, fx) = step(&s, sample(t + k * 10, Some(v), "back"));
            s = n;
            if !fx.is_empty() {
                last = fx;
            }
            if s.phase == Phase::Idle {
                break;
            }
        }
        (s, last)
    }

    fn shown(fx: &[Effect]) -> Option<Shown> {
        fx.iter().find_map(|e| match e {
            Effect::Status { shown, .. } => Some(*shown),
            _ => None,
        })
    }

    fn outcome(fx: &[Effect]) -> Option<(Outcome, String)> {
        fx.iter().find_map(|e| match e {
            Effect::Result { outcome, line, .. } => Some((*outcome, line.clone())),
            _ => None,
        })
    }

    /// From Idle to Watching at `t`.
    fn installed(t: u64) -> State {
        let (s, fx) = step(&State::default(), Event::Tick(facts(t)));
        assert_eq!(fx.last(), Some(&Effect::Install { to: B.into() }));
        let (s, fx) =
            step(&s, Event::Installed { now: t + 60, result: Installed::Done, stopped: false, installed: None });
        assert!(fx.contains(&Effect::Watch));
        s
    }

    #[test]
    fn a_safe_gap_installs_and_two_minutes_of_answers_say_updated() {
        let s = installed(1_000);
        let (s, fx) = step(&s, sample(1_070, None, "r1"));
        assert!(fx.is_empty());
        let (s, _) = step(&s, sample(1_080, Some(B), "r1"));
        let (s, fx) = step(&s, sample(1_150, Some(B), "r1"));
        assert!(fx.is_empty(), "70 s is not two minutes");
        let (s, fx) = step(&s, sample(1_200, Some(B), "r1"));
        assert_eq!(outcome(&fx), Some((Outcome::Updated, "Updated to 0.1.0-rc.15.".into())));
        // An install early in the day: on until a run after its vote's result
        // is final, past 30 hours.
        let until_due = final_of(1) + RUN_GAP_SECS;
        assert!(until_due > 1_200 + PROBATION_SECS);
        assert!(matches!(s.phase, Phase::Probation { until, silent: 0, .. } if until == until_due));
        assert_eq!(s.refused, None);
    }

    /// Healthy at `t`: on probation.
    fn on_probation(t: u64) -> State {
        let s = installed(t);
        let (s, _) = step(&s, sample(t + 70, Some(B), "r1"));
        let (s, fx) = step(&s, sample(t + 70 + HEALTHY_SECS, Some(B), "r1"));
        assert_eq!(outcome(&fx).unwrap().0, Outcome::Updated);
        assert!(matches!(s.phase, Phase::Probation { .. }));
        s
    }

    fn on_b(now: u64, answering: Option<&str>) -> Facts {
        Facts { installed: B.into(), candidate: None, answering: answering.map(Into::into), ..facts(now) }
    }

    #[test]
    fn two_silent_runs_on_probation_go_back() {
        let s = on_probation(0);
        let (s, fx) = step(&s, Event::Tick(on_b(1_000, None)));
        assert!(matches!(s.phase, Phase::Probation { silent: 1, .. }));
        assert_eq!(outcome(&fx), None);
        // An answer in between starts the count again.
        let (s2, _) = step(&s, Event::Tick(on_b(2_000, Some(B))));
        assert!(matches!(s2.phase, Phase::Probation { silent: 0, .. }));
        // So does the holder's Stop.
        let (s3, _) = step(&s, Event::Tick(Facts { stopped: true, ..on_b(2_000, None) }));
        assert!(matches!(s3.phase, Phase::Probation { silent: 0, .. }));
        let (s, fx) = step(&s, Event::Tick(on_b(2_000, None)));
        assert!(fx.contains(&Effect::RollBack { to: A.into() }));
        let (s, fx) = step(&s, Event::RolledBack { now: 2_100, result: Ok(()) });
        assert!(fx.contains(&Effect::Watch) && matches!(s.phase, Phase::Checking { .. }));
        let (s, fx) = answer_as(s, A, 2_110);
        assert_eq!(
            outcome(&fx),
            Some((
                Outcome::RolledBack,
                "0.1.0-rc.15 stopped answering, so this validator went back to 0.1.0-rc.14.".into()
            ))
        );
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.refused.is_some());
    }

    /// Without its page here, the validator's silence says nothing:
    /// probation ends, and nothing goes back.
    #[test]
    fn probation_ends_without_the_page_and_never_goes_back() {
        let s = on_probation(0);
        let line = "turn the page on".to_string();
        for t in [1_000, 2_000] {
            let (n, fx) = step(&s, Event::Tick(Facts { no_page: true, blocked: Some(line.clone()), ..on_b(t, None) }));
            assert_eq!(n.phase, Phase::Idle);
            assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })), "{fx:?}");
            assert!(fx.contains(&Effect::Status {
                shown: Shown::Blocked,
                waiting_for: None,
                blocked: Some(line.clone()),
                checking: None
            }));
        }
    }

    /// Windows started again since the installer ended, and the release
    /// before still runs: the restart didn't finish it, a passing failure
    /// with a true line; with no restart since, it keeps waiting.
    #[test]
    fn a_restart_that_left_the_release_before_is_a_passing_failure() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        let (s, _) =
            step(&s, Event::Installed { now: 10, result: Installed::Restart, stopped: false, installed: None });
        let (s1, _) = step(&s, Event::Tick(Facts { boot: 5, ..facts(5_000) }));
        assert!(matches!(s1.phase, Phase::AwaitRestart { .. }), "booted before the installer ended");
        let (s2, fx) = step(&s, Event::Tick(Facts { boot: 4_000, ..facts(5_000) }));
        assert_eq!(s2.phase, Phase::Idle);
        assert_eq!(s2.tries, Some((B.into(), 1)));
        assert!(
            fx.iter()
                .any(|e| matches!(e, Effect::Log(l) if l.contains("it wasn't installed after the computer restarted"))),
            "{fx:?}"
        );
        let (s3, fx) = step(&s, Event::Tick(Facts { installed: B.into(), boot: 4_000, ..facts(5_000) }));
        assert!(matches!(s3.phase, Phase::Watching { .. }) && fx.contains(&Effect::Watch));
    }

    #[test]
    fn an_install_stopped_for_a_hand_install_refuses_the_release() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        assert!(matches!(s.phase, Phase::Installing { .. }));
        let by_hand = Installed::Later(BY_HAND.into());
        let (s1, fx) = step(&s, Event::Installed { now: 10, result: by_hand, stopped: false, installed: None });
        assert_eq!(s1.phase, Phase::Idle);
        assert_eq!(s1.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::ByHand)));
        assert!(fx.contains(&status(Shown::Idle, None, None)), "{fx:?}");
        // Another installation running: only later.
        let busy = Installed::Later("another installation was running".into());
        let (s2, _) = step(&s, Event::Installed { now: 10, result: busy, stopped: false, installed: None });
        assert!(s2.refused.is_none());
    }

    #[test]
    fn a_clock_step_is_not_a_restart() {
        // The installer ended at 10_000 by the clock.
        let (s, _) = step(&State::default(), Event::Tick(facts(9_990)));
        let (s, _) =
            step(&s, Event::Installed { now: 10_000, result: Installed::Restart, stopped: false, installed: None });
        let wait = Effect::Status {
            shown: Shown::Installing,
            waiting_for: Some(restart_wait(B)),
            blocked: None,
            checking: None,
        };
        // Set forward by up to 10 minutes past the computer's time up: the
        // boot time seems to move on with it, and the updater still waits.
        for boot in [10_001, 10_000 + CLOCK_SLACK] {
            let (s1, fx) = step(&s, Event::Tick(Facts { boot, ..facts(boot + 3_000) }));
            assert!(matches!(s1.phase, Phase::AwaitRestart { .. }) && fx.contains(&wait), "{boot}");
        }
        // Set back after it ran ahead at 10_000, then a restart soon after:
        // seen at the next restart, the step to restart staying meanwhile.
        let (s1, fx) = step(&s, Event::Tick(Facts { boot: 9_900, ..facts(9_950) }));
        assert!(matches!(s1.phase, Phase::AwaitRestart { .. }) && fx.contains(&wait));
        let (s2, _) = step(&s1, Event::Tick(Facts { boot: 10_000 + CLOCK_SLACK + 1, ..facts(11_000) }));
        assert_eq!(s2.phase, Phase::Idle);
        // Going back waits the same way.
        let back = State {
            phase: Phase::AwaitBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 10_000,
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let on_b = |boot| Facts { installed: B.into(), candidate: None, boot, ..facts(boot + 3_000) };
        for boot in [10_001, 10_000 + CLOCK_SLACK, 9_900] {
            let (s1, fx) = step(&back, Event::Tick(on_b(boot)));
            assert!(matches!(s1.phase, Phase::AwaitBack { .. }) && s1.refused.is_none(), "{boot}");
            assert!(outcome(&fx).is_none(), "{boot}");
        }
        let (s1, _) = step(&back, Event::Tick(on_b(10_000 + CLOCK_SLACK + 1)));
        assert_eq!(s1.phase, Phase::Idle);
    }

    /// A block clears the hour of silence: the hour starts again after it.
    #[test]
    fn a_block_starts_the_hour_of_silence_again() {
        let s = State { unanswered_since: Some(1), ..State::default() };
        let (n, _) = step(&s, Event::Tick(Facts { blocked: Some("x".into()), ..facts(2) }));
        assert_eq!(n.unanswered_since, None);
    }

    /// A Go back by hand from B is recorded on the first run that sees A
    /// installed, whatever that run finds: the switch off (then on),
    /// nothing downloaded, or the vote's hold. B isn't installed again,
    /// its file or any other when the updater didn't install it.
    #[test]
    fn a_go_back_by_hand_is_never_lost() {
        let b_sha = "b".repeat(64);
        // B running and seen; installed by the updater (its file known) or not.
        let on_b_seen = |by_updater: bool| {
            let (s, _) =
                step(&State::default(), Event::Tick(Facts { installed: B.into(), candidate: None, ..facts(0) }));
            let last = by_updater.then(|| Refused { version: B.into(), sha256: b_sha.clone(), why: Why::Failed });
            State { installed_last: last, ..s }
        };
        let back_on_a = |s: &State, f: Facts| step(s, Event::Tick(Facts { installed: A.into(), ..f }));
        let wait = Gap::Wait("after today's vote".into());
        for by_updater in [true, false] {
            let cases = [
                ("switch off", Facts { auto: false, ..facts(100) }),
                ("nothing downloaded", Facts { candidate: None, ..facts(100) }),
                ("the vote's hold", Facts { gap: wait.clone(), ..facts(100) }),
            ];
            for (what, f) in cases {
                let (n, fx) = back_on_a(&on_b_seen(by_updater), f);
                let r = n.refused.clone().unwrap_or_else(|| panic!("{what}: not recorded"));
                assert_eq!((r.version.as_str(), r.why), (B, Why::ByHand), "{what}");
                assert_eq!(r.sha256, if by_updater { b_sha.clone() } else { String::new() }, "{what}");
                assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })), "{what}: {fx:?}");
                // Later: the switch on, B downloaded (even another file of
                // it when the updater didn't install it), a safe gap.
                let sha = if by_updater { b_sha.clone() } else { "e".repeat(64) };
                let c = Candidate { version: B.into(), sha256: sha, back: Back::Yes };
                let (_, fx) = back_on_a(&n, Facts { candidate: Some(c), ..facts(900) });
                assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })), "{what}: installed again: {fx:?}");
            }
        }
        // A newer release's refusal stays.
        let c = Refused { version: "0.1.0-rc.16".into(), sha256: "c".repeat(64), why: Why::Failed };
        let s = State { refused: Some(c.clone()), ..on_b_seen(true) };
        let (n, _) = back_on_a(&s, Facts { candidate: None, ..facts(100) });
        assert_eq!(n.refused, Some(c));
        assert!(older(A, B) && older(B, "0.1.0") && older("0.1.0", "0.1.1") && !older(B, A) && !older("x", B));
    }

    #[test]
    fn probation_ends_after_a_day_or_for_an_urgent_release() {
        let s = on_probation(0);
        let (s1, fx) = step(&s, Event::Tick(on_b(final_of(1) + RUN_GAP_SECS + 1_000, None)));
        assert_eq!(s1.phase, Phase::Idle);
        assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })));
        // A newer release waits for it; an urgent one ends it at once, and
        // installs.
        let c = Candidate { version: "0.1.0-rc.16".into(), sha256: "d".repeat(64), back: Back::Yes };
        let (s2, fx) = step(&s, Event::Tick(Facts { candidate: Some(c.clone()), ..on_b(5_000, Some(B)) }));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })) && matches!(s2.phase, Phase::Probation { .. }));
        let (s2, fx) = step(&s, Event::Tick(Facts { candidate: Some(c), urgent: true, ..on_b(5_000, Some(B)) }));
        assert!(fx.contains(&Effect::Install { to: "0.1.0-rc.16".into() }));
        assert!(matches!(s2.phase, Phase::Installing { .. }));
        // Someone went back by hand: it ends, nothing else.
        let (s3, fx) = step(&s, Event::Tick(Facts { installed: A.into(), ..on_b(5_000, Some(A)) }));
        assert_eq!(s3.phase, Phase::Idle);
        assert_eq!(outcome(&fx), None);
    }

    #[test]
    fn it_never_goes_back_across_releases_in_between() {
        let far = Facts {
            candidate: Some(Candidate { version: B.into(), sha256: "b".repeat(64), back: Back::Between }),
            ..facts(0)
        };
        let (s, _) = step(&State::default(), Event::Tick(far));
        assert_eq!(s.back, Back::Between);
        let (s, _) = step(&s, Event::Installed { now: 60, result: Installed::Done, stopped: false, installed: None });
        let (s, fx) = step(&s, sample(60 + WATCH_SECS, None, "r1"));
        assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })));
        assert_eq!(outcome(&fx), Some((Outcome::Failed, no_back_line(A, B))));
        assert_eq!(s.phase, Phase::Idle);
        assert!(s.refused.is_some());
    }

    #[test]
    fn a_duty_near_waits_with_the_nodes_words() {
        let f = Facts { gap: Gap::Wait("It installs once the day's vote is sent.".into()), ..facts(10) };
        let (s, fx) = step(&State::default(), Event::Tick(f));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(
            fx,
            vec![Effect::Status {
                shown: Shown::Ready,
                waiting_for: Some("It installs once the day's vote is sent.".into()),
                blocked: None,
                checking: None
            }]
        );
    }

    #[test]
    fn a_node_that_doesnt_answer_for_an_hour_has_no_duty_left() {
        let f = |now| Facts { gap: Gap::Unanswered, ..facts(now) };
        let (s, fx) = step(&State::default(), Event::Tick(f(100)));
        assert_eq!(shown(&fx), Some(Shown::Ready));
        assert_eq!(s.unanswered_since, Some(100));
        let (s, fx) = step(&s, Event::Tick(f(100 + UNANSWERED_SECS - 1)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        // An answer in between starts the hour again.
        let (s2, _) = step(&s, Event::Tick(facts(200)));
        assert!(matches!(s2.phase, Phase::Installing { .. }));
        let (s, fx) = step(&s, Event::Tick(f(100 + UNANSWERED_SECS)));
        assert!(fx.contains(&Effect::Install { to: B.into() }));
        assert_eq!(s.unanswered_since, None);
    }

    #[test]
    fn the_holders_stop_installs_and_watches_nothing() {
        let f = Facts { gap: Gap::Unanswered, stopped: true, ..facts(5) };
        let (s, fx) = step(&State::default(), Event::Tick(f));
        assert!(fx.contains(&Effect::Install { to: B.into() }));
        let (s, fx) = step(&s, Event::Installed { now: 50, result: Installed::Done, stopped: true, installed: None });
        assert_eq!(outcome(&fx).unwrap().0, Outcome::Updated);
        assert!(!fx.contains(&Effect::Watch));
        assert_eq!(s.phase, Phase::Idle);
    }

    #[test]
    fn off_blocked_nothing_newer_or_refused_install_nothing() {
        let none = |f: Facts| {
            let (s, fx) = step(&State::default(), Event::Tick(f));
            assert_eq!(s.phase, Phase::Idle);
            assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
            shown(&fx)
        };
        assert_eq!(none(Facts { auto: false, ..facts(1) }), Some(Shown::Off));
        assert_eq!(none(Facts { blocked: Some("x".into()), ..facts(1) }), Some(Shown::Blocked));
        assert_eq!(none(Facts { candidate: None, ..facts(1) }), Some(Shown::Idle));
        let same = Candidate { version: A.into(), sha256: "a".repeat(64), back: Back::Yes };
        assert_eq!(none(Facts { candidate: Some(same), ..facts(1) }), Some(Shown::Idle));
        let refused = State {
            refused: Some(Refused { version: B.into(), sha256: "b".repeat(64), why: Why::Failed }),
            ..State::default()
        };
        let (_, fx) = step(&refused, Event::Tick(facts(1)));
        assert_eq!(shown(&fx), Some(Shown::Idle));
        // Another file of the same release is tried.
        let other = Facts {
            candidate: Some(Candidate { version: B.into(), sha256: "c".repeat(64), back: Back::Yes }),
            ..facts(1)
        };
        let (_, fx) = step(&refused, Event::Tick(other));
        assert!(fx.contains(&Effect::Install { to: B.into() }));
    }

    #[test]
    fn no_answers_within_ten_minutes_go_back_and_refuse_that_file() {
        let s = installed(0);
        let (s, fx) = step(&s, sample(WATCH_SECS - 10, None, "r1"));
        assert!(fx.is_empty());
        let (s, fx) = step(&s, sample(60 + WATCH_SECS, Some(A), "r1"));
        assert!(fx.contains(&Effect::RollBack { to: A.into() }));
        assert!(matches!(s.phase, Phase::RollingBack { .. }));
        let (s, fx) = step(&s, Event::RolledBack { now: 900, result: Ok(()) });
        // The line waits until the release before answers.
        assert_eq!(outcome(&fx), None);
        let (s, fx) = answer_as(s, A, 910);
        assert_eq!(
            outcome(&fx),
            Some((
                Outcome::RolledBack,
                "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14.".into()
            ))
        );
        assert_eq!(s.refused, Some(Refused { version: B.into(), sha256: "b".repeat(64), why: Why::RolledBack }));
        // The next run installs nothing of it.
        let (_, fx) = step(&s, Event::Tick(facts(2_000)));
        assert_eq!(shown(&fx), Some(Shown::Idle));
    }

    #[test]
    fn three_restarts_go_back() {
        let mut s = installed(0);
        for (i, t) in [70u64, 80, 90, 100].iter().enumerate() {
            let (n, fx) = step(&s, sample(*t, Some(B), &format!("r{i}")));
            s = n;
            if i < 3 {
                assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })), "{i}");
            } else {
                assert!(fx.contains(&Effect::RollBack { to: A.into() }));
            }
        }
    }

    #[test]
    fn a_way_back_that_fails_says_so_and_refuses() {
        let s = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let (s, fx) = step(&s, Event::RolledBack { now: 1, result: Err("the kept installer is gone".into()) });
        let (o, line) = outcome(&fx).unwrap();
        assert_eq!(o, Outcome::Failed);
        assert_eq!(
            line,
            "0.1.0-rc.15 didn't run properly, and going back to 0.1.0-rc.14 failed: the kept installer is gone. \
             Install the next release from 6529.io/validator once it's out."
        );
        assert!(s.refused.is_some());
    }

    #[test]
    fn failures_passing_three_times_or_failing_once_are_refused() {
        let mut s = State::default();
        for i in 1..=MAX_TRIES {
            let (n, _) = step(&s, Event::Tick(facts(u64::from(i) * 1000)));
            let (n, fx) = step(
                &n,
                Event::Installed {
                    now: 1,
                    result: Installed::Retry("another install was running".into()),
                    stopped: false,
                    installed: None,
                },
            );
            s = n;
            if i < MAX_TRIES {
                assert_eq!(s.tries, Some((B.into(), i)));
                assert_eq!(outcome(&fx), None);
            } else {
                // Refused; nothing touched the validator, so no check.
                assert_eq!(outcome(&fx).unwrap(), (Outcome::Failed, failed_line(A, B, "another install was running")));
                assert_eq!(s.phase, Phase::Idle);
                assert!(s.refused.is_some() && s.tries.is_none());
            }
        }
        let (n, _) = step(&State::default(), Event::Tick(facts(1)));
        let (n, fx) = step(
            &n,
            Event::Installed { now: 2, result: Installed::Failed("code 1603".into()), stopped: false, installed: None },
        );
        assert_eq!(outcome(&fx), None, "first, the release before must answer");
        let (n, fx) = answer_as(n, A, 10);
        assert_eq!(
            outcome(&fx).unwrap().1,
            "0.1.0-rc.15 couldn't be installed: code 1603. This validator still runs 0.1.0-rc.14, and installs the next release by itself."
        );
        assert!(n.refused.is_some());
    }

    #[test]
    fn runs_cut_short_go_on() {
        // Restarted while installing: installed after all, then watched.
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        let after = Facts { installed: B.into(), ..facts(500) };
        let (w, fx) = step(&s, Event::Tick(after.clone()));
        assert!(fx.contains(&Effect::Watch));
        assert!(matches!(w.phase, Phase::Watching { at: 500, .. }));
        // ... or not: a passing failure.
        let (i, fx) = step(&s, Event::Tick(facts(500)));
        assert_eq!(i.phase, Phase::Idle);
        assert_eq!(i.tries, Some((B.into(), 1)));
        assert_eq!(outcome(&fx), None);
        // Restarted while watching: the watch starts again.
        let (w2, fx) = step(&w, Event::Tick(Facts { now: 5_000, ..after }));
        assert!(fx.contains(&Effect::Watch));
        assert!(matches!(w2.phase, Phase::Watching { at: 5_000, since: None, .. }));
        // Restarted while going back: back again.
        let rb = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let (_, fx) = step(&rb, Event::Tick(Facts { installed: B.into(), ..facts(9) }));
        assert!(fx.contains(&Effect::RollBack { to: A.into() }));
    }

    #[test]
    fn a_restart_of_windows_finishes_the_install() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        let (s, fx) =
            step(&s, Event::Installed { now: 9, result: Installed::Restart, stopped: false, installed: None });
        assert_eq!(shown(&fx), Some(Shown::Installing));
        let (s2, fx) = step(&s, Event::Tick(facts(1_000)));
        assert!(matches!(s2.phase, Phase::AwaitRestart { .. }));
        assert!(fx.contains(&Effect::Status {
            shown: Shown::Installing,
            waiting_for: Some(restart_wait(B)),
            blocked: None,
            checking: None
        }));
        let (s3, fx) = step(&s, Event::Tick(Facts { installed: B.into(), ..facts(2_000) }));
        assert!(fx.contains(&Effect::Watch));
        assert!(matches!(s3.phase, Phase::Watching { .. }));
    }

    /// A third release found installed while one installs, or waits for
    /// Windows' restart to finish (also after its day), was installed by
    /// hand: the one that was installing isn't installed again, nothing
    /// goes back, and the run goes idle.
    #[test]
    fn a_release_installed_by_hand_meanwhile_is_never_installed_over() {
        const C: &str = "0.1.0-rc.16";
        let (installing, _) = step(&State::default(), Event::Tick(facts(0)));
        assert!(matches!(installing.phase, Phase::Installing { .. }));
        let (restart, _) =
            step(&installing, Event::Installed { now: 9, result: Installed::Restart, stopped: false, installed: None });
        assert!(matches!(restart.phase, Phase::AwaitRestart { .. }));
        for (s, now) in [(&installing, 100), (&restart, 100), (&restart, 9 + 30 * 86_400)] {
            let (n, fx) = step(s, Event::Tick(Facts { installed: C.into(), ..facts(now) }));
            assert_eq!(n.phase, Phase::Idle, "{:?}", s.phase);
            assert_eq!(n.refused, Some(Refused { version: B.into(), sha256: "b".repeat(64), why: Why::ByHand }));
            assert!(!fx.iter().any(|f| matches!(f, Effect::Install { .. } | Effect::RollBack { .. })), "{fx:?}");
            assert_eq!(shown(&fx), Some(Shown::Idle));
            // The next run doesn't install B over it.
            let (_, fx) = step(&n, Event::Tick(Facts { installed: C.into(), ..facts(now + 900) }));
            assert!(!fx.iter().any(|f| matches!(f, Effect::Install { .. })), "{fx:?}");
        }
        // The release before still found: a passing failure, tried again.
        let (n, _) = step(&installing, Event::Tick(facts(100)));
        assert_eq!(n.phase, Phase::Idle);
        assert_ne!(n.refused.as_ref().map(|r| r.why), Some(Why::ByHand));
    }

    #[test]
    fn late_answers_change_nothing_and_the_state_reads_back() {
        let s = State::default();
        for e in [
            Event::Installed { now: 1, result: Installed::Done, stopped: false, installed: None },
            sample(1, Some(B), "r"),
            Event::RolledBack { now: 1, result: Ok(()) },
        ] {
            assert_eq!(step(&s, e), (s.clone(), Vec::new()));
        }
        let w = installed(0);
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains("\"phase\":\"watching\""), "{json}");
        assert_eq!(serde_json::from_str::<State>(&json).unwrap(), w);
        assert_eq!(serde_json::from_str::<State>(r#"{"phase":"idle"}"#).unwrap(), State::default());
    }

    #[test]
    fn a_hand_install_or_a_hand_go_back_isnt_overruled() {
        // During the watch: the validator answers as a third release.
        let s = installed(0);
        let (s1, fx) = step(&s, sample(70, Some("0.1.0-rc.16"), "r9"));
        assert_eq!(s1.phase, Phase::Idle);
        assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. } | Effect::Result { .. })));
        // A run after a restart that finds the old release: the install
        // didn't hold, and the release before is checked.
        let (s2, fx) = step(&s, Event::Tick(facts(500)));
        assert!(matches!(s2.phase, Phase::Checking { .. }) && fx.contains(&Effect::Watch));
        assert!(s2.refused.is_some());
        // On probation, the holder went back: B is refused, never put back.
        let p = on_probation(0);
        assert_eq!(p.installed_last, Some(Refused { version: B.into(), sha256: "b".repeat(64), why: Why::Failed }));
        let (p1, fx) = step(&p, Event::Tick(Facts { installed: A.into(), ..on_b(5_000, Some(A)) }));
        assert_eq!(p1.phase, Phase::Idle);
        assert_eq!(p1.refused.as_ref().map(|r| r.version.as_str()), Some(B));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        // Later, out of probation: the same holds.
        let after = State { phase: Phase::Idle, refused: None, ..p };
        let (a1, fx) = step(&after, Event::Tick(facts(PROBATION_SECS * 2)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        assert!(a1.refused.is_some());
    }

    /// Windows finishes the install at its next restart, however long
    /// that takes: the step to restart stays, nothing installs again, and
    /// no try counts; the restart then puts the release in place, watched.
    #[test]
    fn a_restart_still_to_come_is_waited_for_without_a_limit() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        let (s, _) =
            step(&s, Event::Installed { now: 10, result: Installed::Restart, stopped: false, installed: None });
        for days in [1, 2, 30] {
            let (s1, fx) = step(&s, Event::Tick(facts(10 + days * 86_400)));
            assert!(matches!(s1.phase, Phase::AwaitRestart { .. }), "after {days} days");
            assert_eq!(s1.tries, None);
            assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })), "{fx:?}");
            assert_eq!(outcome(&fx), None);
            assert!(fx.contains(&Effect::Status {
                shown: Shown::Installing,
                waiting_for: Some(restart_wait(B)),
                blocked: None,
                checking: None
            }));
        }
        let (s2, fx) = step(&s, Event::Tick(Facts { installed: B.into(), ..facts(10 + 30 * 86_400) }));
        assert!(matches!(s2.phase, Phase::Watching { .. }));
        assert!(fx.contains(&Effect::Watch));
    }

    #[test]
    fn going_back_the_list_no_longer_allows_says_so() {
        let s = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let (_, fx) = step(&s, Event::RolledBack { now: 1, result: Err(NOT_ALLOWED.into()) });
        assert_eq!(outcome(&fx), Some((Outcome::Failed, not_allowed_line(A, B))));
    }

    /// What the status effect says the updater waits for.
    fn waiting(fx: &[Effect]) -> Option<String> {
        fx.iter().find_map(|e| match e {
            Effect::Status { waiting_for, .. } => waiting_for.clone(),
            _ => None,
        })
    }

    fn rolling(late: bool) -> State {
        State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late,
                vote: None,
            },
            ..State::default()
        }
    }

    /// Going back that Windows finishes at its next restart (3010): the new
    /// release runs until then, so the updater keeps saying to restart until
    /// the release before is installed again, then checks it as after any
    /// way back. The release is refused as one that went back.
    #[test]
    fn going_back_that_windows_finishes_at_its_restart_waits_for_it() {
        let (s, fx) = step(&rolling(false), Event::RolledBack { now: 1, result: Err(RESTART_TO_GO_BACK.into()) });
        assert_eq!(outcome(&fx), None, "nothing has gone back yet");
        assert_eq!(shown(&fx), Some(Shown::Installing));
        assert_eq!(waiting(&fx).as_deref(), Some("Restart Windows to finish going back to 0.1.0-rc.14."));
        assert!(back_restart_wait(A).starts_with(BACK_RESTART_WAIT));
        assert!(matches!(s.phase, Phase::AwaitBack { late: false, .. }));
        assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::RolledBack)));
        // Days later, still not restarted: the same step.
        let (s1, fx) = step(&s, Event::Tick(on_b(5 * 86_400, Some(B))));
        assert!(matches!(s1.phase, Phase::AwaitBack { .. }));
        assert_eq!(waiting(&fx), Some(back_restart_wait(A)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. } | Effect::RollBack { .. })));
        // Windows restarted and put A back: A must answer, then the line.
        let (s2, fx) = step(&s, Event::Tick(Facts { candidate: None, ..facts(9_000) }));
        assert!(fx.contains(&Effect::Watch));
        assert_eq!(waiting(&fx), Some(going_back_line(A, B)));
        let (s2, fx) = answer_as(s2, A, 9_010);
        assert_eq!(outcome(&fx), Some((Outcome::RolledBack, rolled_back_line(A, B))));
        assert_eq!(s2.phase, Phase::Idle);
        // Late on probation: the line says it stopped answering.
        let (l, _) = step(&rolling(true), Event::RolledBack { now: 1, result: Err(RESTART_TO_GO_BACK.into()) });
        let (l, _) = step(&l, Event::Tick(Facts { candidate: None, ..facts(9_000) }));
        let (_, fx) = answer_as(l, A, 9_010);
        assert_eq!(outcome(&fx), Some((Outcome::RolledBack, stopped_line(A, B))));
    }

    /// The step to restart ends when the holder installs another release by
    /// hand, or turns automatic updates off.
    #[test]
    fn going_back_at_a_restart_ends_by_hand_never_when_turned_off() {
        let (s, _) = step(&rolling(false), Event::RolledBack { now: 1, result: Err(RESTART_TO_GO_BACK.into()) });
        // Turned off: Windows still goes back at its restart, so the wait
        // and its words stay.
        let (off, fx) = step(&s, Event::Tick(Facts { auto: false, ..on_b(100, Some(B)) }));
        assert!(matches!(off.phase, Phase::AwaitBack { .. }));
        assert_eq!(shown(&fx), Some(Shown::Installing));
        assert_eq!(waiting(&fx), Some(back_restart_wait(A)));
        // ... and once the release before is installed, it is checked.
        let (back, fx) = step(&off, Event::Tick(Facts { auto: false, candidate: None, ..facts(200) }));
        assert!(matches!(back.phase, Phase::Checking { .. }));
        assert!(fx.contains(&Effect::Watch));
        let c = "0.1.0-rc.16";
        let (hand, fx) = step(&s, Event::Tick(Facts { installed: c.into(), candidate: None, ..facts(100) }));
        assert_eq!(hand.phase, Phase::Idle);
        assert_eq!(shown(&fx), Some(Shown::Idle));
        assert_eq!(outcome(&fx), None);
        // B stays refused: it isn't installed again.
        assert_eq!(hand.refused.as_ref().map(|r| r.version.as_str()), Some(B));
    }

    /// While the release before is checked, the status says what the
    /// updater does, never that it installs the release it left.
    #[test]
    fn checking_the_release_before_says_why() {
        let (_, fx) = step(&rolling(false), Event::RolledBack { now: 1, result: Ok(()) });
        assert_eq!(
            waiting(&fx).as_deref(),
            Some("Going back to 0.1.0-rc.14, because 0.1.0-rc.15 didn't run properly.")
        );
        let (s, _) = step(&State::default(), Event::Tick(facts(1)));
        let (s, fx) = step(
            &s,
            Event::Installed { now: 2, result: Installed::Failed("code 1603".into()), stopped: false, installed: None },
        );
        assert_eq!(shown(&fx), Some(Shown::Installing));
        assert_eq!(
            waiting(&fx).as_deref(),
            Some("Checking that 0.1.0-rc.14 still runs, because 0.1.0-rc.15 couldn't be installed.")
        );
        // A run cut short checks again, with the same words.
        let (c, fx) = step(&s, Event::Tick(facts(50)));
        assert!(matches!(c.phase, Phase::Checking { .. }));
        assert_eq!(waiting(&fx), Some(checking_line(A, B)));
        // The release before never answers: the line says the new one never ran.
        let (_, fx) = step(&s, sample(2 + WATCH_SECS, None, "r"));
        let (o, line) = outcome(&fx).unwrap();
        assert_eq!(o, Outcome::Failed);
        assert_eq!(
            line,
            "0.1.0-rc.15 couldn't be installed, and 0.1.0-rc.14 didn't answer within 10 minutes after it. If the \
             validator isn't running now, restart this computer, and if it still doesn't start, install the newest \
             release from 6529.io/validator."
        );
    }

    /// An install that failed while the holder's Stop is on file: nothing
    /// runs, so the line says what is installed.
    #[test]
    fn a_failed_install_while_stopped_says_what_is_installed() {
        let (s, _) = step(&State::default(), Event::Tick(Facts { stopped: true, ..facts(1) }));
        let (s, fx) = step(
            &s,
            Event::Installed { now: 2, result: Installed::Failed("code 1603".into()), stopped: true, installed: None },
        );
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(
            outcome(&fx),
            Some((
                Outcome::Failed,
                "0.1.0-rc.15 couldn't be installed: code 1603. This validator still has 0.1.0-rc.14, and installs \
                 the next release by itself."
                    .into()
            ))
        );
    }

    #[test]
    fn a_busy_installer_waits_without_counting_and_a_broken_one_says_so() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        for _ in 0..5 {
            let (n, fx) = step(
                &s,
                Event::Installed {
                    now: 1,
                    result: Installed::Later("another install".into()),
                    stopped: false,
                    installed: None,
                },
            );
            assert_eq!((n.phase.clone(), n.tries.clone(), n.refused.clone()), (Phase::Idle, None, None));
            assert_eq!(outcome(&fx), None);
        }
        let (n, fx) = step(
            &s,
            Event::Installed { now: 1, result: Installed::Broken("x".into()), stopped: false, installed: None },
        );
        assert_eq!(outcome(&fx), Some((Outcome::Failed, broken_line(A, B, "x"))));
        assert!(n.refused.is_some());
    }

    #[test]
    fn a_stop_during_the_watch_still_counts_as_installed_here() {
        let s = installed(0);
        let stop = Event::Sample(Sample { now: 70, version: None, run: None, stopped: true });
        let (s, fx) = step(&s, stop);
        assert_eq!(outcome(&fx).unwrap().0, Outcome::Updated);
        assert_eq!(s.installed_last.as_ref().map(|r| r.version.as_str()), Some(B));
    }

    #[test]
    fn a_way_back_cut_short_looks_at_what_is_installed() {
        let rb = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        // Already back on A: going back again, whole, starts the validator.
        let (s, fx) = step(&rb, Event::Tick(facts(9)));
        assert!(fx.contains(&Effect::RollBack { to: A.into() }));
        assert!(matches!(s.phase, Phase::RollingBack { .. }));
        assert!(fx.contains(&Effect::Status {
            shown: Shown::Installing,
            waiting_for: Some(going_back_line(A, B)),
            blocked: None,
            checking: None
        }));
        // Still on B: back again.
        let (_, fx) = step(&rb, Event::Tick(Facts { installed: B.into(), ..facts(9) }));
        assert!(fx.contains(&Effect::RollBack { to: A.into() }));
        // A third release, installed by hand: left as it is.
        let (s, fx) = step(&rb, Event::Tick(Facts { installed: "0.1.0-rc.16".into(), ..facts(9) }));
        assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })));
        assert_eq!(s.phase, Phase::Idle);
    }

    #[test]
    fn a_release_installed_by_hand_and_left_by_hand_isnt_put_back() {
        // Idle runs see B installed (Update now), then A (the holder's Go back).
        let on_b = Facts { installed: B.into(), candidate: None, ..facts(1) };
        let (s, _) = step(&State::default(), Event::Tick(on_b));
        assert_eq!(s.installed_seen.as_deref(), Some(B));
        let (s, fx) = step(&s, Event::Tick(facts(2)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::ByHand)));
        // A newer release still installs.
        let c = Candidate { version: "0.1.0-rc.16".into(), sha256: "e".repeat(64), back: Back::Yes };
        let (_, fx) = step(&s, Event::Tick(Facts { candidate: Some(c), ..facts(3) }));
        assert!(fx.contains(&Effect::Install { to: "0.1.0-rc.16".into() }));
    }

    #[test]
    fn going_back_the_list_forbids_says_why_and_a_long_reason_is_cut() {
        let far = Candidate { version: B.into(), sha256: "b".repeat(64), back: Back::NotAllowed };
        let (s, _) = step(&State::default(), Event::Tick(Facts { candidate: Some(far), ..facts(0) }));
        let (s, _) = step(&s, Event::Installed { now: 60, result: Installed::Done, stopped: false, installed: None });
        let (_, fx) = step(&s, sample(60 + WATCH_SECS, None, "r1"));
        assert_eq!(outcome(&fx), Some((Outcome::Failed, not_allowed_line(A, B))));
        let long = format!("Windows refused it\n{}", "x".repeat(400));
        let line = failed_line(A, B, &long);
        assert!(line.contains(": Windows refused it."), "{line}");
        assert!(line.len() < 300, "{line}");
        assert!(failed_line(A, B, &"y".repeat(400)).len() < 300);
    }

    #[test]
    fn a_release_before_that_doesnt_start_again_says_so() {
        let rb = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let (s, _) = step(&rb, Event::RolledBack { now: 100, result: Ok(()) });
        let (s, fx) = step(&s, sample(100 + WATCH_SECS - 1, None, "r"));
        assert_eq!(outcome(&fx), None);
        let (s, fx) = step(&s, sample(100 + WATCH_SECS, None, "r"));
        assert_eq!(outcome(&fx), Some((Outcome::Failed, not_back_up_line(A, B))));
        assert_eq!(s.phase, Phase::Idle);
        // The holder's Stop during the check: the line as it was meant.
        let (s, _) = step(&rb, Event::RolledBack { now: 100, result: Ok(()) });
        let stop = Event::Sample(Sample { now: 110, version: None, run: None, stopped: true });
        let (_, fx) = step(&s, stop);
        assert_eq!(outcome(&fx).unwrap().0, Outcome::RolledBack);
    }

    /// A failed install whose release before must still be checked: after
    /// a passing failure's last try, and when the install didn't hold
    /// through a restart. With the holder's Stop, nothing runs to check.
    #[test]
    fn every_failed_install_checks_the_release_before() {
        let tick = |s: &State, f: Facts| step(s, Event::Tick(f));
        let mut s = State::default();
        // Cut short by a restart of the computer while it installed, three
        // times: the installer ran, so the release before is checked.
        for k in 0..MAX_TRIES {
            let (n, _) = tick(&s, facts(1_000 * u64::from(k)));
            assert!(matches!(n.phase, Phase::Installing { .. }), "{:?}", n.phase);
            let (n, fx) = tick(&n, facts(1_000 * u64::from(k) + 1));
            s = n;
            if k + 1 < MAX_TRIES {
                assert_eq!(outcome(&fx), None);
            } else {
                assert!(matches!(s.phase, Phase::Checking { outcome: Outcome::Failed, .. }), "{:?}", s.phase);
                assert!(fx.contains(&Effect::Watch));
            }
        }
        let (s, fx) = answer_as(s, A, 2_010);
        let (o, line) = outcome(&fx).unwrap();
        assert_eq!((o, s.phase), (Outcome::Failed, Phase::Idle));
        assert!(
            line.starts_with(
                "0.1.0-rc.15 couldn't be installed: the computer restarted while it installed. This validator still runs"
            ),
            "{line}"
        );
        // Watching, and after a restart the release before is installed.
        let w = installed(100);
        let f = Facts { installed: A.into(), ..facts(5_000) };
        let (c, fx) = tick(&w, f.clone());
        assert!(matches!(c.phase, Phase::Checking { .. }) && fx.contains(&Effect::Watch), "{:?}", c.phase);
        assert_eq!(c.refused.as_ref().map(|r| r.version.as_str()), Some(B));
        // Stopped by the holder meanwhile: the line says what is installed.
        let stop = Event::Sample(Sample { now: 5_010, version: None, run: None, stopped: true });
        let (_, fx) = step(&c, stop);
        let why = "it wasn't installed after the computer restarted";
        assert_eq!(outcome(&fx), Some((Outcome::Failed, failed_stopped_line(A, B, why))));
        // Stopped already: no check.
        let (i, fx) = tick(&w, Facts { stopped: true, ..f });
        assert_eq!((i.phase, outcome(&fx)), (Phase::Idle, Some((Outcome::Failed, failed_stopped_line(A, B, why)))));
        // A failed install, then Stop during the check: "still has".
        let (n, _) = tick(&State::default(), facts(10));
        let (c, _) = step(
            &n,
            Event::Installed { now: 20, result: Installed::Failed("x".into()), stopped: false, installed: None },
        );
        let (_, fx) = step(&c, Event::Sample(Sample { now: 30, version: None, run: None, stopped: true }));
        assert_eq!(outcome(&fx), Some((Outcome::Failed, failed_stopped_line(A, B, "x"))));
    }

    /// An installer that ran and stopped on a full disk: tried again, and
    /// the last try checks the release before, which the installer stopped.
    #[test]
    fn a_full_disk_checks_the_release_before_at_the_last_try() {
        let mut s = State::default();
        for k in 0..MAX_TRIES {
            let t = 1_000 * u64::from(k);
            let (n, _) = step(&s, Event::Tick(facts(t)));
            let r = Installed::RetryAfterRun("this computer's disk is full".into());
            let (n, fx) = step(&n, Event::Installed { now: t + 1, result: r, stopped: false, installed: None });
            s = n;
            if k + 1 < MAX_TRIES {
                assert_eq!((s.phase.clone(), outcome(&fx)), (Phase::Idle, None));
            } else {
                assert!(matches!(s.phase, Phase::Checking { outcome: Outcome::Failed, .. }), "{:?}", s.phase);
            }
        }
        let (s, fx) = answer_as(s, A, 2_010);
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(outcome(&fx), Some((Outcome::Failed, failed_line(A, B, "this computer's disk is full"))));
    }

    /// A look whose run can't be read (run/api.json) counts nothing: no
    /// restart, and the run it answered from is kept.
    #[test]
    fn a_look_without_its_run_counts_nothing() {
        // Answering as the release before, without a run: not healthy.
        let w0 = installed(100);
        let (w0, _) = step(&w0, sample(200, Some(B), "r1"));
        let old = Event::Sample(Sample { now: 210, version: Some(A.into()), run: None, stopped: false });
        let (w1, _) = step(&w0, old);
        assert!(matches!(w1.phase, Phase::Watching { since: None, .. }), "{:?}", w1.phase);
        let w = installed(100);
        let (w, _) = step(&w, sample(200, Some(B), "r1"));
        let unsure = Event::Sample(Sample { now: 210, version: Some(B.into()), run: None, stopped: false });
        let (w2, fx) = step(&w, unsure);
        assert!(fx.is_empty());
        assert_eq!(w2, w, "nothing changed");
        let (w3, _) = step(&w2, sample(220, Some(B), "r1"));
        assert!(matches!(w3.phase, Phase::Watching { restarts: 0, .. }), "{:?}", w3.phase);
    }

    /// An older release installed by hand during the watch: the watch
    /// ends, and the release it left isn't installed over it later.
    #[test]
    fn an_older_hand_install_during_the_watch_isnt_overruled() {
        let older = "0.1.0-rc.13";
        let w = installed(100);
        for (s, fx) in [
            step(&w, sample(200, Some(older), "r9")),
            step(&w, Event::Tick(Facts { installed: older.into(), ..facts(5_000) })),
        ] {
            assert_eq!(s.phase, Phase::Idle);
            assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. } | Effect::Result { .. })));
            assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::ByHand)));
            let (_, fx) = step(&s, Event::Tick(Facts { installed: older.into(), ..facts(6_000) }));
            assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        }
    }

    /// As it was about to go back, another release was installed by hand:
    /// it doesn't go back, and the release it left isn't installed again.
    #[test]
    fn a_hand_install_as_it_goes_back_isnt_overruled() {
        let rb = State {
            phase: Phase::RollingBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 0,
                why: "x".into(),
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let (s, fx) = step(&rb, Event::RolledBack { now: 100, result: Err(BY_HAND.into()) });
        assert_eq!((s.phase.clone(), outcome(&fx)), (Phase::Idle, None));
        assert_eq!(s.refused.map(|r| (r.version, r.why)), Some((B.to_string(), Why::ByHand)));
    }

    /// The holder installed the newer release by hand and went back between
    /// two runs: the program is another file, naming the same release.
    /// Counted as on purpose: the newer release isn't installed over it,
    /// also once it is offered later; another install by hand clears that.
    #[test]
    fn a_quick_go_back_by_hand_is_never_overruled() {
        let file = |f: &str, now| Facts { installed_file: Some(f.into()), ..facts(now) };
        let (s, _) = step(&State::default(), Event::Tick(Facts { candidate: None, ..file("x1", 0) }));
        // Between two runs: B installed by hand, then A again.
        let (s, fx) = step(&s, Event::Tick(Facts { candidate: None, ..file("x2", 900) }));
        assert_eq!(s.replaced_on.as_deref(), Some(A));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })));
        // B is offered later: not installed.
        let (s, fx) = step(&s, Event::Tick(file("x2", 1_800)));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })), "{fx:?}");
        // Under its own true reason: installed again by hand, not left.
        assert_eq!(s.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, Why::Reinstalled)));
        // A newer one, rc.16, offered later: not installed either, until
        // one is installed by hand.
        let c = Candidate { version: "0.1.0-rc.16".into(), sha256: "c".repeat(64), back: Back::Yes };
        let (s, fx) = step(&s, Event::Tick(Facts { candidate: Some(c.clone()), ..file("x2", 2_700) }));
        assert!(!fx.iter().any(|e| matches!(e, Effect::Install { .. })), "{fx:?}");
        assert_eq!(s.refused.as_ref().map(|r| r.why), Some(Why::Reinstalled));
        // Update now installs B by hand: updates install by themselves
        // again, rc.16 the next.
        let (s, fx) = step(&s, Event::Tick(Facts { installed: B.into(), candidate: Some(c), ..file("y1", 3_600) }));
        assert_eq!(s.replaced_on, None);
        assert_eq!(fx.last(), Some(&Effect::Install { to: "0.1.0-rc.16".into() }), "{fx:?}");
        // The same file each run: installs as ever.
        let (s, _) = step(&State::default(), Event::Tick(Facts { candidate: None, ..file("x1", 0) }));
        let (s, fx) = step(&s, Event::Tick(file("x1", 900)));
        assert_eq!(fx.last(), Some(&Effect::Install { to: B.into() }));
        assert_eq!(s.installed_seen_file, None, "the updater changes it from here");
    }

    /// Going back left the system's install unfinished, and the holder ran
    /// the command the updater's line gave: the program is another file,
    /// naming the same release, and it isn't counted as an install by
    /// hand. A run that saw the new file before the install finished is
    /// undone by the next.
    #[test]
    fn finishing_an_install_as_told_is_not_by_hand() {
        let file = |f: &str, now| Facts { installed_file: Some(f.into()), ..facts(now) };
        let line = || Some("Going back left the install unfinished. Run the command.".to_string());
        let (s, _) = step(&State::default(), Event::Tick(Facts { blocked: line(), ..file("x1", 0) }));
        let (s, fx) = step(&s, Event::Tick(Facts { finished_as_told: true, ..file("x2", 900) }));
        assert_eq!((s.replaced_on.clone(), s.refused.clone()), (None, None));
        assert!(fx.iter().any(|e| matches!(e, Effect::Log(l) if l.contains("not by hand"))), "{fx:?}");
        assert_eq!(fx.last(), Some(&Effect::Install { to: B.into() }), "{fx:?}");
        // A run while the install ran saw the new file, the line gone with
        // dpkg busy: refused for a run, then not.
        let (s, _) = step(&State::default(), Event::Tick(Facts { blocked: line(), ..file("x1", 0) }));
        let (s, _) = step(&s, Event::Tick(file("x2", 900)));
        assert_eq!(s.refused.as_ref().map(|r| r.why), Some(Why::Reinstalled));
        let (s, fx) = step(&s, Event::Tick(Facts { finished_as_told: true, ..file("x2", 1_800) }));
        assert_eq!((s.replaced_on.clone(), s.refused.clone()), (None, None));
        assert_eq!(fx.last(), Some(&Effect::Install { to: B.into() }), "{fx:?}");
    }

    /// Windows started again since the way back's installer ended, and the
    /// release that wasn't healthy still runs: going back failed, with a
    /// true line; no restart since, it keeps waiting.
    #[test]
    fn a_restart_that_didnt_finish_going_back_says_so() {
        let wait = State {
            phase: Phase::AwaitBack {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                at: 100,
                late: false,
                vote: None,
            },
            ..State::default()
        };
        let on_b = |boot| Facts { installed: B.into(), candidate: None, boot, ..facts(5_000) };
        let (s, fx) = step(&wait, Event::Tick(on_b(50)));
        assert!(matches!(s.phase, Phase::AwaitBack { .. }));
        assert!(fx.contains(&Effect::Status {
            shown: Shown::Installing,
            waiting_for: Some(back_restart_wait(A)),
            blocked: None,
            checking: None
        }));
        let (s, fx) = step(&wait, Event::Tick(on_b(4_000)));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(s.refused.as_ref().map(|r| r.why), Some(Why::Failed));
        let line = back_failed_line(A, B, &format!("{B} was still installed after the computer restarted"));
        assert_eq!(outcome(&fx), Some((Outcome::Failed, line)));
    }

    /// Automatic updates turned off on probation: the probation ends, and
    /// silence no longer sends it back.
    #[test]
    fn probation_ends_when_automatic_updates_are_turned_off() {
        let p = on_probation(0);
        let (s, fx) = step(&p, Event::Tick(Facts { auto: false, ..on_b(1_000, None) }));
        assert_eq!(s.phase, Phase::Idle);
        assert!(!fx.iter().any(|e| matches!(e, Effect::RollBack { .. })));
    }

    /// Windows' way back across a version drop that needs the holder: its
    /// own lines, whole, with no stock ending, under 150 characters with the
    /// longest version names; the steps come through the machine as they
    /// are.
    #[test]
    fn a_way_back_by_hand_says_its_steps_whole() {
        let (from, to) = ("0.1.0-rc.26", "0.27.0");
        let by_hand = back_by_hand_line(from, to);
        let steps = format!("Copy 0.1.0-rc.26's Setup.exe from {KEPT_BACK}, uninstall 0.27.0, then run the copy.");
        assert_eq!(by_hand, format!("0.27.0 didn't run properly. {steps}"));
        assert_eq!(KEPT_BACK, r"%ProgramData%\6529-validator-updater\kept\back");
        let left = file_left_line(from, to);
        let steps = format!("copy 0.1.0-rc.26's Setup.exe from {KEPT_BACK}, uninstall, run the copy.");
        assert_eq!(left, format!("A file of 0.27.0 stayed. Restart Windows, {steps}"));
        for line in [&by_hand, &left] {
            assert!(line.chars().count() < 150, "{} characters: {line}", line.chars().count());
            assert!(!line.contains('\u{2026}') && !line.contains("6529.io") && !line.contains(".md"), "{line}");
        }
        let repair = REPAIR_NOW.to_string();
        assert!(repair.chars().count() < 150 && repair.contains("verified installer from 6529.io/validator"));
        for (why, line) in [(NO_INSTALLER_KEPT, &by_hand), (FILE_LEFT, &left), (REPAIR_NOW, &repair)] {
            let s = State {
                phase: Phase::RollingBack {
                    from: from.into(),
                    to: to.into(),
                    sha256: "b".repeat(64),
                    why: "stopped answering".into(),
                    late: false,
                    vote: None,
                    at: 0,
                },
                ..State::default()
            };
            let (_, fx) = step(&s, Event::RolledBack { now: 10, result: Err(why.into()) });
            assert_eq!(outcome(&fx), Some((Outcome::Failed, line.clone())));
        }
    }

    /// A long reason ends at a whole word, with an ellipsis.
    #[test]
    fn a_long_reason_ends_at_a_word() {
        let why = format!("{} tail", "word ".repeat(40));
        let line = failed_line(A, B, &why);
        assert!(line.contains("word word\u{2026} This validator still runs"), "{line}");
        assert!(!line.contains("wor\u{2026}"));
        assert_eq!(reason("The disk is full."), "the disk is full");
    }

    // The probation reads the new release's first day's vote.

    const DAY: u64 = 86_400;
    /// An install at 20:00 UTC on day 0: its first vote, day 1's, is final
    /// at 19:30 UTC the next day, within the probation's 30 hours.
    const LATE: u64 = 20 * 3_600;
    /// The probation's start after a watch begun at `t`: [`on_probation`]
    /// is healthy 190 seconds after the install.
    const fn start_of(t: u64) -> u64 {
        t + 190
    }
    /// When the probation of a watch begun at `t` ends by time: 30 hours
    /// after it began, or a run after its vote's result is final, whichever
    /// is later.
    fn until_of(t: u64) -> u64 {
        (start_of(t) + PROBATION_SECS).max(final_of(first_vote_after(t + 60)) + RUN_GAP_SECS)
    }
    const SIGNED: KeyVote = KeyVote::Signed { published: true, in_certificate: true };

    /// Day 1's vote: the data here, computed at 00:25, result "r", with
    /// `keys`; no certificate at two thirds yet.
    fn vote(keys: Vec<KeyVote>) -> Vote {
        Vote {
            day: 1,
            closes: DAY + 19 * 3_600,
            final_at: DAY + 19 * 3_600 + 1_800,
            input: true,
            computed_at: Some(DAY + 1_500),
            root: Some("r".into()),
            not_signed: None,
            keys,
            paused: false,
            agreed: vec![],
            signer_refused: false,
            compute_failed: false,
        }
    }

    /// A run on probation at `now`, the new release answering, the node's
    /// record of the vote `v`.
    fn run(s: &State, now: u64, v: Option<Vote>) -> (State, Vec<Effect>) {
        step(s, Event::Tick(Facts { vote: v.map(Box::new), ..on_b(now, Some(B)) }))
    }

    fn goes_back(fx: &[Effect]) -> bool {
        fx.contains(&Effect::RollBack { to: A.into() })
    }

    /// From a way back's start: it goes back, and the release before
    /// answers; the line then.
    fn went_back(s: State, now: u64) -> (State, String) {
        let (s, _) = step(&s, Event::RolledBack { now, result: Ok(()) });
        let (s, fx) = answer_as(s, A, now + 10);
        let (o, line) = outcome(&fx).expect("a line once the release before answers");
        assert_eq!(o, Outcome::RolledBack);
        (s, line)
    }

    /// Runs every 15 minutes from `from`, the last at or before `to`, the
    /// record `v` with its data here from 00:15 on day 1; `stopped` says
    /// when the holder's Stop is on file, `asleep` when no run comes (the
    /// computer off or asleep). Stops at the first run that ends the
    /// probation.
    fn runs(
        s: State,
        from: u64,
        to: u64,
        v: &Vote,
        stopped: &dyn Fn(u64) -> bool,
        asleep: &dyn Fn(u64) -> bool,
    ) -> (State, Vec<Effect>, u64) {
        let data_at = |t: u64| Vote { input: v.input && t >= DAY + 900, ..v.clone() };
        runs_of(s, from, to, &data_at, stopped, asleep)
    }

    /// [`runs`], with the record each run finds.
    fn runs_of(
        s: State,
        from: u64,
        to: u64,
        v: &dyn Fn(u64) -> Vote,
        stopped: &dyn Fn(u64) -> bool,
        asleep: &dyn Fn(u64) -> bool,
    ) -> (State, Vec<Effect>, u64) {
        let seen = |t: u64| {
            if asleep(t) {
                Seen::Asleep
            } else if stopped(t) {
                Seen::Stopped
            } else {
                Seen::Up
            }
        };
        runs_with(s, from, to, v, &seen, 0)
    }

    /// What a run of the updater finds.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Seen {
        /// The new release answers.
        Up,
        /// It doesn't answer, with no Stop on file.
        Silent,
        /// The holder's Stop is on file.
        Stopped,
        /// No run: the computer is off or asleep.
        Asleep,
        /// It answers, and the computer started again since the last run.
        Booted,
    }

    /// Runs every 15 minutes from `from`, the last at or before `to`: each
    /// finds `seen`, and when the node answers, the record `v` and the
    /// node's own time, `behind` the updater's clock. Stops at the first run
    /// that ends the probation.
    fn runs_with(
        mut s: State,
        from: u64,
        to: u64,
        v: &dyn Fn(u64) -> Vote,
        seen: &dyn Fn(u64) -> Seen,
        behind: u64,
    ) -> (State, Vec<Effect>, u64) {
        let (mut fx, mut now) = (Vec::new(), from);
        while now + 900 <= to {
            now += 900;
            let k = seen(now);
            if k == Seen::Asleep {
                continue;
            }
            let up = matches!(k, Seen::Up | Seen::Booted);
            let f = Facts {
                stopped: k == Seen::Stopped,
                vote: up.then(|| Box::new(v(now))),
                node_now: up.then_some(now - behind),
                urgent: false,
                boot: if k == Seen::Booted { now - 60 } else { 0 },
                ..on_b(now, up.then_some(B))
            };
            (s, fx) = step(&s, Event::Tick(f));
            if !matches!(s.phase, Phase::Probation { .. }) {
                break;
            }
        }
        (s, fx, now)
    }

    /// The two TDH programs got different results, so it held its vote
    /// back: back it goes, and the line names the vote. So does a result
    /// that didn't match its input, and a signing record that refused the
    /// day for good.
    #[test]
    fn a_vote_held_back_goes_back() {
        let p = on_probation(LATE);
        let held = Vote { not_signed: Some(Miss::Mismatch), keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let (s, fx) = run(&p, DAY + 3_600, Some(held));
        assert!(goes_back(&fx), "{fx:?}");
        assert!(
            matches!(s.phase, Phase::RollingBack { vote: Some(Fault::NotSigned), late: false, .. }),
            "{:?}",
            s.phase
        );
        let (s, line) = went_back(s, DAY + 3_700);
        assert_eq!(line, "0.1.0-rc.15 didn't sign the day's result, so this validator went back to 0.1.0-rc.14.");
        assert_eq!(s.refused.map(|r| r.why), Some(Why::RolledBack));
        // A result that didn't match its input, the key told so at the close.
        let invalid = vote(vec![KeyVote::NotSigned(Miss::Invalid)]);
        assert!(goes_back(&run(&p, DAY + 20 * 3_600, Some(invalid.clone())).1));
        // ... but with no result computed, the day's data was at fault.
        let no_result = Vote { computed_at: None, root: None, not_signed: Some(Miss::Invalid), ..invalid };
        assert!(!goes_back(&run(&p, DAY + 3_600, Some(no_result)).1));
        // The signing record refused the day for good: back at once.
        let signer = Vote { signer_refused: true, ..vote(vec![KeyVote::NotSigned(Miss::Signer)]) };
        let (s, fx) = run(&p, DAY + 1_800, Some(signer));
        assert!(goes_back(&fx), "{fx:?}");
        assert_eq!(went_back(s, DAY + 9_000).1, vote_back_line(A, B));
    }

    /// A signing record that is busy or can't be written (a full disk), or
    /// is missing, is tried again, and the node says so at a lower level:
    /// never held against the release, however long it lasts.
    #[test]
    fn a_signing_record_that_fails_for_a_passing_reason_never_sends_back() {
        by_time(LATE, &vote(vec![KeyVote::NotSigned(Miss::Signer)]));
        by_time(LATE, &vote(vec![SIGNED, KeyVote::NotSigned(Miss::Signer)]));
    }

    /// Its result differs from the one a certificate of more than two
    /// thirds holds: back, with its own line. With no certificate at two
    /// thirds, the network's split is judged by time.
    #[test]
    fn a_result_other_than_two_thirds_signed_goes_back() {
        let p = on_probation(LATE);
        let other = Vote { agreed: vec!["x".into()], ..vote(vec![SIGNED]) };
        let (s, fx) = run(&p, DAY + 3_600, Some(other));
        assert!(goes_back(&fx), "{fx:?}");
        assert!(matches!(s.phase, Phase::RollingBack { vote: Some(Fault::OtherRoot), .. }), "{:?}", s.phase);
        assert_eq!(
            went_back(s, DAY + 3_700).1,
            "0.1.0-rc.15's result for the day differs from the network's, so this validator went back to 0.1.0-rc.14."
        );
        // Out, and in no certificate at two thirds: on until the end.
        let split = vote(vec![SIGNED]);
        let (s, fx) = run(&p, DAY + 20 * 3_600, Some(split.clone()));
        assert!(!goes_back(&fx) && matches!(s.phase, Phase::Probation { .. }), "{fx:?}");
        let (s, fx) = run(&s, start_of(LATE) + PROBATION_SECS, Some(split));
        assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None));
        assert!(!goes_back(&fx));
    }

    /// Signed, out, and in this node's certificate at two thirds: the
    /// probation ends with its line, 25 hours after an install early in the
    /// day, before its 30 hours; not before all of that.
    #[test]
    fn a_vote_signed_and_in_the_certificate_passes_before_30_hours() {
        let p = on_probation(0);
        let agreed = |k: KeyVote| Vote { agreed: vec!["r".into()], ..vote(vec![k]) };
        for (k, agreed_root) in [
            (SIGNED, false),
            (KeyVote::Signed { published: false, in_certificate: false }, true),
            (KeyVote::Signed { published: true, in_certificate: false }, true),
            (KeyVote::Pending, true),
        ] {
            let v = if agreed_root { agreed(k) } else { vote(vec![k]) };
            let (s, fx) = run(&p, DAY + 1_800, Some(v));
            assert!(matches!(s.phase, Phase::Probation { .. }) && outcome(&fx).is_none(), "{k:?}: {fx:?}");
        }
        let now = DAY + 3_600;
        assert!(now > start_of(0) + 24 * 3_600 && now < start_of(0) + PROBATION_SECS);
        let (s, fx) = run(&p, now, Some(agreed(SIGNED)));
        assert_eq!(s.phase, Phase::Idle);
        assert_eq!(
            outcome(&fx),
            Some((Outcome::Updated, "0.1.0-rc.15 signed its first day's vote, and the network agreed with it.".into()))
        );
        assert!(!goes_back(&fx) && s.refused.is_none());
        // A key no authorization counts that day doesn't hold it back.
        let two = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED, KeyVote::NotSigned(Miss::NotGranted)]) };
        assert_eq!(run(&p, now, Some(two)).0.phase, Phase::Idle);
    }

    /// Signed and never sent out, or out and in no certificate of this
    /// node's: the network never had it, so the vote can't be judged. Time
    /// ends the probation, with a line that says so; it isn't a fault.
    #[test]
    fn a_vote_that_never_went_out_ends_by_time_and_says_so() {
        let end = until_of(LATE);
        let never = |_: u64| false;
        for (k, said) in [
            (
                KeyVote::Signed { published: false, in_certificate: false },
                "0.1.0-rc.15 signed its first day's vote, but the vote didn't go out, so this validator couldn't \
                 check it. 0.1.0-rc.15 stays installed.",
            ),
            (
                KeyVote::Signed { published: true, in_certificate: false },
                "0.1.0-rc.15 signed and sent its first day's vote, but this validator's certificate for the day \
                 doesn't hold it, so this validator couldn't check it. 0.1.0-rc.15 stays installed.",
            ),
        ] {
            let v = Vote { agreed: vec!["r".into()], ..vote(vec![k]) };
            let (s, fx, now) = runs(on_probation(LATE), start_of(LATE), end + 900, &v, &never, &never);
            assert!(now >= end && s.phase == Phase::Idle, "{k:?}: {:?}", s.phase);
            assert_eq!(outcome(&fx), Some((Outcome::Updated, said.into())), "{k:?}");
            assert!(!goes_back(&fx));
        }
        // A newer release installs at that end: the line doesn't say the
        // release stays.
        let v = Vote {
            agreed: vec!["r".into()],
            ..vote(vec![KeyVote::Signed { published: false, in_certificate: false }])
        };
        let (s, _, _) = runs(on_probation(LATE), start_of(LATE), end - 60, &v, &never, &never);
        let (n, fx) = offered(&s, end, Some(v), offer(C), false);
        assert_eq!(installs(&fx), Some(C), "{fx:?}");
        assert!(matches!(n.phase, Phase::Installing { .. }));
        assert_eq!(
            outcome(&fx).map(|o| o.1),
            Some(
                "0.1.0-rc.15 signed its first day's vote, but the vote didn't go out, so this validator couldn't \
                 check it."
                    .into()
            )
        );
        // Out and in its certificate, the network short of two thirds: no
        // line, as before.
        let (s, fx, _) = runs(on_probation(LATE), start_of(LATE), end + 900, &vote(vec![SIGNED]), &never, &never);
        assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None));
    }

    /// Runs every 15 minutes to the end of the probation, with `v` each
    /// time: never back, on probation until its last minute, then over by
    /// time with no line.
    fn by_time(t: u64, v: &Vote) {
        let end = until_of(t);
        let (s, fx, now) = runs(on_probation(t), start_of(t), end - 60, v, &|_| false, &|_| false);
        assert!(matches!(s.phase, Phase::Probation { .. }), "{v:?}: over at {now}: {fx:?}");
        let (s, fx) = run(&s, end, Some(v.clone()));
        assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None), "{v:?}");
        assert!(!goes_back(&fx));
    }

    /// The holder paused signing: the day says nothing of the release, so
    /// time ends the probation, at 30 hours.
    #[test]
    fn a_paused_day_passes_by_time() {
        let paused = Vote { paused: true, keys: vec![KeyVote::NotSigned(Miss::Paused)], ..vote(vec![]) };
        by_time(LATE, &paused);
        // Even with nothing computed by the close.
        by_time(LATE, &Vote { computed_at: None, root: None, ..paused });
        // A key paused alone, as the record has it.
        by_time(LATE, &vote(vec![KeyVote::NotSigned(Miss::Paused)]));
    }

    /// No key here, or none an authorization counts that day: time only,
    /// whatever the day's record says.
    #[test]
    fn no_key_is_time_only() {
        for keys in [vec![], vec![KeyVote::NotSigned(Miss::NotGranted)]] {
            by_time(LATE, &Vote { not_signed: Some(Miss::Mismatch), ..vote(keys.clone()) });
            by_time(LATE, &Vote { computed_at: None, root: None, ..vote(keys.clone()) });
            by_time(LATE, &Vote { agreed: vec!["x".into()], ..vote(keys) });
        }
        // Not the release's either: the clock, Ethereum, the history.
        by_time(LATE, &vote(vec![KeyVote::NotSigned(Miss::Other)]));
    }

    /// The day's data was here at 00:15 and nothing was computed by the
    /// close. Running all along, that is the release's: back, with the
    /// vote's line. With the holder's Stop on file meanwhile, or the
    /// computer asleep, never: time ends it.
    #[test]
    fn a_window_closed_while_the_holder_had_stopped_it_never_goes_back() {
        let missed = Vote { computed_at: None, root: None, keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let never = |_: u64| false;
        let (s, fx, now) = runs(on_probation(LATE), start_of(LATE), missed.final_at + 900, &missed, &never, &never);
        assert!(goes_back(&fx), "{fx:?}");
        assert!(now >= missed.final_at, "judged once the day's result is final, at {now}");
        assert!(matches!(s.phase, Phase::RollingBack { vote: Some(Fault::NotComputed), .. }), "{:?}", s.phase);
        assert_eq!(went_back(s, now + 60).1, vote_back_line(A, B));
        // Computed after the close, its key BEHIND: the same.
        let late = Vote {
            computed_at: Some(missed.closes + 600),
            keys: vec![KeyVote::NotSigned(Miss::Missed)],
            ..vote(vec![])
        };
        let (_, fx, _) = runs(on_probation(LATE), start_of(LATE), late.final_at + 900, &late, &never, &never);
        assert!(goes_back(&fx), "{fx:?}");
        let end = until_of(LATE);
        let held = |t: u64| (DAY + 10 * 3_600..DAY + 18 * 3_600).contains(&t);
        type When<'a> = &'a dyn Fn(u64) -> bool;
        let cases: [(&str, When, When); 2] = [("stopped", &held, &never), ("asleep", &never, &held)];
        for (what, stopped, asleep) in cases {
            for v in [&missed, &late] {
                let (s, fx, now) = runs(on_probation(LATE), start_of(LATE), end - 60, v, stopped, asleep);
                assert!(!goes_back(&fx), "{what}: back at {now}");
                assert!(matches!(s.phase, Phase::Probation { .. }), "{what}: {:?}", s.phase);
                let (s, fx) = run(&s, end, Some(v.clone()));
                assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None), "{what}");
            }
        }
        // The data came an hour or less before the close: Ethereum's, not
        // the release's.
        let came = missed.closes - COMPUTE_SECS + 1;
        let data_late = |t: u64| Vote { input: t >= came, ..missed.clone() };
        let (s, fx, now) = runs_of(on_probation(LATE), start_of(LATE), end - 60, &data_late, &never, &never);
        assert!(!goes_back(&fx) && matches!(s.phase, Phase::Probation { .. }), "back at {now}");
        // The node still waits for Ethereum (no data yet): time.
        by_time(LATE, &Vote { input: false, ..missed.clone() });
        // One run that finds it down while it computes (it crashed and
        // starts again) changes nothing: back all the same. A restart of
        // the computer since the run before, as a Stop, starts the count
        // again.
        let down = |n: u64| if n == start_of(LATE) + 56 * 900 { Seen::Silent } else { Seen::Up };
        let data = |n: u64| Vote { input: n >= DAY + 900, ..missed.clone() };
        assert!((DAY..missed.closes).contains(&(start_of(LATE) + 56 * 900)));
        let (s, fx, _) = runs_with(on_probation(LATE), start_of(LATE), missed.final_at + 900, &data, &down, 0);
        assert!(goes_back(&fx), "{:?}", s.phase);
        let booted = |n: u64| if n == start_of(LATE) + 56 * 900 { Seen::Booted } else { Seen::Up };
        let (s, fx, _) = runs_with(on_probation(LATE), start_of(LATE), end - 60, &data, &booted, 0);
        assert!(!goes_back(&fx) && matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
    }

    /// The vote's times are the node's: they are compared with the node's
    /// own clock, not the updater's. With the node two hours behind, a
    /// window closed with nothing computed is judged once the node's day is
    /// final, not the updater's.
    #[test]
    fn the_votes_times_are_compared_with_the_nodes_clock() {
        let missed = Vote { computed_at: None, root: None, keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let up = |_: u64| Seen::Up;
        // The node's data from its own 00:15 on.
        let behind = 2 * 3_600;
        let data = |n: u64| Vote { input: n - behind >= DAY + 900, ..missed.clone() };
        let at = missed.final_at + 900;
        let (s, fx, now) = runs_with(on_probation(LATE), start_of(LATE), at, &data, &up, behind);
        assert!(
            !goes_back(&fx) && matches!(s.phase, Phase::Probation { .. }),
            "judged at {now} by the updater's clock"
        );
        let (s, fx, now) = runs_with(s, now, at + behind, &data, &up, behind);
        assert!(goes_back(&fx) && now - behind >= missed.final_at, "{:?} at {now}", s.phase);
    }

    /// The vote passed early: the probation still watches the release's
    /// silence until 24 hours after the watch, as a release that stops
    /// later is the likeliest failure. Two silent runs then, and back.
    #[test]
    fn a_passed_vote_still_goes_back_when_the_release_stops_answering() {
        let p = on_probation(LATE);
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        let (s, fx) = run(&p, DAY + 3_600, Some(agreed));
        assert_eq!(outcome(&fx), Some((Outcome::Updated, vote_passed_line(B))));
        assert!(matches!(s.phase, Phase::Probation { passed: true, .. }), "{:?}", s.phase);
        let (s, _) = step(&s, Event::Tick(on_b(DAY + 4_500, None)));
        let (s, fx) = step(&s, Event::Tick(on_b(DAY + 5_400, None)));
        assert!(goes_back(&fx), "{fx:?}");
        assert_eq!(went_back(s, DAY + 5_500).1, stopped_line(A, B));
        // Answering, it ends 24 hours after the watch, with no other line.
        let (s, _) = run(&p, DAY + 3_600, Some(Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) }));
        let (s1, fx) = run(&s, start_of(LATE) + SILENCE_SECS - 60, None);
        assert!(matches!(s1.phase, Phase::Probation { passed: true, .. }) && outcome(&fx).is_none());
        assert_eq!(waiting(&fx), None, "the vote is no longer what it checks");
        let (s2, fx) = run(&s1, start_of(LATE) + SILENCE_SECS, None);
        assert_eq!((s2.phase, outcome(&fx)), (Phase::Idle, None));
    }

    /// An install early in the day: its first vote's result is final 43
    /// hours after, past the 30 hours, and the whole day is judged all the
    /// same. A late window, past the probation's end too, is judged at its
    /// close when the day can be judged, and ends by time when it can't.
    #[test]
    fn a_vote_judged_after_30_hours_is_judged_all_the_same() {
        assert!(start_of(0) + PROBATION_SECS < final_of(1) && until_of(0) == final_of(1) + RUN_GAP_SECS);
        let p = on_probation(0);
        // Another result reaches two thirds at 10:00, after the 30 hours.
        let other = Vote { agreed: vec!["x".into()], ..vote(vec![SIGNED]) };
        let (s, fx) = run(&p, DAY + 10 * 3_600, Some(other));
        assert!(goes_back(&fx) && matches!(s.phase, Phase::RollingBack { vote: Some(Fault::OtherRoot), .. }));
        // Its own result reaches two thirds then: it passes.
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        assert_eq!(outcome(&run(&p, DAY + 10 * 3_600, Some(agreed)).1).map(|o| o.0), Some(Outcome::Updated));
        // Signed and out, no certificate at two thirds by the day's end:
        // time, a run after the result is final.
        by_time(0, &vote(vec![SIGNED]));
        // A late window: day 1 signed in day 2's, closing at 19:00 UTC on
        // day 2, its data here from 20:00 on day 1, nothing computed.
        let late = Vote {
            closes: 2 * DAY + 19 * 3_600,
            final_at: 2 * DAY + 19 * 3_600 + 1_800,
            computed_at: None,
            root: None,
            keys: vec![KeyVote::Pending],
            ..vote(vec![])
        };
        let data = |n: u64| Vote { input: n >= DAY + 20 * 3_600, ..late.clone() };
        let never = |_: u64| false;
        let (s, fx, now) = runs_of(on_probation(LATE), start_of(LATE), late.final_at + 900, &data, &never, &never);
        assert!(now > until_of(LATE) && now >= late.final_at && goes_back(&fx), "{:?} at {now}", s.phase);
        assert!(matches!(s.phase, Phase::RollingBack { vote: Some(Fault::NotComputed), .. }));
        // Its data not here an hour before that close: time ends it.
        let none = |_: u64| Vote { input: false, ..late.clone() };
        let (s, fx, _) = runs_of(on_probation(LATE), start_of(LATE), until_of(LATE), &none, &never, &never);
        assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None));
        assert!(!goes_back(&fx));
    }

    /// What the status says on probation: the release, its first day's
    /// vote, and about when that day's result is final; the end of the
    /// probation when that comes first.
    #[test]
    fn on_probation_the_status_says_which_vote_it_checks_and_when() {
        let says = |fx: &[Effect]| {
            fx.iter().find_map(|e| match e {
                Effect::Status { shown, waiting_for, checking, .. } => {
                    Some((*shown, waiting_for.clone(), checking.clone()))
                }
                _ => None,
            })
        };
        let s = installed(LATE);
        let (s, _) = step(&s, sample(LATE + 70, Some(B), "r1"));
        let (p, fx) = step(&s, sample(start_of(LATE), Some(B), "r1"));
        assert!(matches!(p.phase, Phase::Probation { day: Some(1), .. }), "{:?}", p.phase);
        let expect = (
            Shown::Idle,
            Some(
                "0.1.0-rc.15 is installed. This validator checks it through its first day's vote, about 19:30 UTC."
                    .into(),
            ),
            Some(Checking { version: B.into(), at_unix: final_of(1) }),
        );
        assert_eq!(says(&fx), Some(expect.clone()));
        assert_eq!(says(&run(&p, LATE + 3_600, None).1), Some(expect));
        // An install early in the day: the vote's time all the same, past
        // the 30 hours.
        let early = on_probation(0);
        let (_, fx) = run(&early, 3_600, None);
        assert_eq!(says(&fx).and_then(|s| s.2), Some(Checking { version: B.into(), at_unix: final_of(1) }));
        // A late window: its own final time.
        let late = Vote { closes: 2 * DAY + 19 * 3_600, final_at: 2 * DAY + 19 * 3_600 + 1_800, ..vote(vec![]) };
        let (_, fx) = run(&p, DAY + 3_600, Some(late));
        assert_eq!(says(&fx).and_then(|s| s.2).map(|c| c.at_unix), Some(2 * DAY + 19 * 3_600 + 1_800));
        assert_eq!(
            vote_check_line(B, 2 * DAY + 6 * 3_600 + 180),
            "0.1.0-rc.15 is installed. This validator checks it through its first day's vote, about 06:03 UTC."
        );
    }

    /// A probation an updater before this one wrote (no vote day, 24
    /// hours) reads as this one's: its vote is the first cycle after its
    /// start, and it lasts 30 hours from then, or until a run after that
    /// vote's result is final.
    #[test]
    fn an_older_updaters_probation_reads_as_this_ones() {
        let began = start_of(LATE);
        let old = format!(
            r#"{{"phase":"probation","from":"{A}","to":"{B}","sha256":"{}","until":{},"silent":0,"back":"yes"}}"#,
            "b".repeat(64),
            began + 24 * 3_600
        );
        let s: State = serde_json::from_str(&old).unwrap();
        assert_eq!(s.vote_day(), Some(1));
        // Past its old end: on until the vote is judged.
        let after = began + 24 * 3_600 + 600;
        let (n, fx) = run(&s, after, Some(vote(vec![SIGNED])));
        assert!(
            matches!(n.phase, Phase::Probation { day: Some(1), until, .. } if until == began + PROBATION_SECS),
            "{:?} {fx:?}",
            n.phase
        );
        let held = Vote { not_signed: Some(Miss::Mismatch), ..vote(vec![KeyVote::Pending]) };
        assert!(goes_back(&run(&s, after, Some(held)).1));
    }

    /// The release before reads the state this one writes on probation and
    /// on the way back: its own fields as they were, the new ones left
    /// aside. A way back cut short, or one Windows finishes at its restart,
    /// is ended by the release before's own run, with its own line: going
    /// back to 0.1.0-rc.14 that way, the line is its "didn't run properly",
    /// as it doesn't read the vote. Going back to this release that way, the
    /// line names the vote.
    #[test]
    fn the_release_before_reads_the_new_fields() {
        // 0.1.0-rc.14's own shape of these phases.
        #[derive(Debug, Deserialize)]
        #[serde(tag = "phase", rename_all = "snake_case")]
        #[allow(dead_code)]
        enum Before {
            Probation {
                from: String,
                to: String,
                sha256: String,
                until: u64,
                silent: u32,
            },
            RollingBack {
                from: String,
                to: String,
                sha256: String,
                at: u64,
                why: String,
                #[serde(default)]
                late: bool,
            },
            AwaitBack {
                from: String,
                to: String,
                sha256: String,
                at: u64,
                #[serde(default)]
                late: bool,
            },
        }
        #[derive(Debug, Deserialize)]
        struct BeforeState {
            #[serde(flatten)]
            phase: Before,
            #[serde(default)]
            refused: Option<Refused>,
        }
        let read = |s: &State| serde_json::from_str::<BeforeState>(&serde_json::to_string(s).unwrap()).unwrap();
        let p = on_probation(LATE);
        let (p, _) = run(&p, LATE + 3_600, None);
        assert!(matches!(p.phase, Phase::Probation { up_since: Some(_), seen: Some(_), .. }));
        assert!(matches!(read(&p).phase, Before::Probation { until, .. } if until == start_of(LATE) + PROBATION_SECS));
        let held = Vote { not_signed: Some(Miss::Mismatch), ..vote(vec![KeyVote::Pending]) };
        let (rb, _) = run(&p, DAY + 3_600, Some(held));
        assert!(matches!(read(&rb).phase, Before::RollingBack { late: false, .. }));
        let (wait, _) = step(&rb, Event::RolledBack { now: DAY + 3_700, result: Err(RESTART_TO_GO_BACK.into()) });
        assert!(matches!(wait.phase, Phase::AwaitBack { vote: Some(Fault::NotSigned), .. }), "{:?}", wait.phase);
        let before = read(&wait);
        assert!(matches!(before.phase, Before::AwaitBack { late: false, .. }));
        assert_eq!(before.refused.map(|r| r.why), Some(Why::RolledBack));
        // Windows' restart puts 0.1.0-rc.14 back, and its own run ends it:
        // its line is chosen by `late` alone.
        let line_before = |b: &Before| match b {
            Before::AwaitBack { from, to, late: true, .. } => stopped_line(from, to),
            Before::AwaitBack { from, to, late: false, .. } => rolled_back_line(from, to),
            _ => unreachable!(),
        };
        assert_eq!(
            line_before(&read(&wait).phase),
            "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14."
        );
        // A release that reads the vote, as this one, names it.
        let (c, _) = step(&wait, Event::Tick(Facts { candidate: None, ..facts(DAY + 9_000) }));
        let (_, fx) = answer_as(c, A, DAY + 9_010);
        assert_eq!(outcome(&fx), Some((Outcome::RolledBack, vote_back_line(A, B))));
    }

    /// The compute hangs. Installed at 13:00 UTC, the probation's 30 hours
    /// end at 19:03 the next day, after the window's close at 19:00 and
    /// before the day's result is final at 19:30. The day's data was here
    /// from 00:15 and the release answered all along, so the window that
    /// closed with nothing computed is still judged: back. Past the 30
    /// hours the status still says what it waits for. With no day to judge
    /// (the data an hour or less before the close, the computer asleep, or
    /// the day computed in time) time ends it, a run after 19:30.
    #[test]
    fn a_compute_that_hangs_is_judged_past_the_30_hours() {
        let t = 13 * 3_600;
        let thirty = start_of(t) + PROBATION_SECS;
        let end = until_of(t);
        let hung = Vote { computed_at: None, root: None, keys: vec![KeyVote::Pending], ..vote(vec![]) };
        assert!(hung.closes < thirty && thirty < hung.final_at, "the 30 hours end between the close and 19:30");
        let never = |_: u64| false;
        let (s, fx, now) = runs(on_probation(t), start_of(t), thirty, &hung, &never, &never);
        assert!(now >= thirty && matches!(s.phase, Phase::Probation { .. }), "{:?} at {now}: {fx:?}", s.phase);
        assert_eq!(
            waiting(&fx).as_deref(),
            Some("0.1.0-rc.15 is installed. This validator checks it through its first day's vote, about 19:30 UTC.")
        );
        let (s, fx, now) = runs(s, now, hung.final_at + 900, &hung, &never, &never);
        assert!(now >= hung.final_at && goes_back(&fx), "{fx:?}");
        assert!(matches!(s.phase, Phase::RollingBack { vote: Some(Fault::NotComputed), .. }), "{:?}", s.phase);
        assert_eq!(went_back(s, now + 60).1, vote_back_line(A, B));
        // Nothing to judge: the 30 hours end it, with no line.
        let came = hung.closes - COMPUTE_SECS + 1;
        let data_late = |n: u64| Vote { input: n >= came, ..hung.clone() };
        let asleep = |n: u64| (DAY + 10 * 3_600..DAY + 18 * 3_600).contains(&n);
        let in_time = vote(vec![SIGNED]);
        let data_early = |_: u64| hung.clone();
        let in_time_f = |_: u64| in_time.clone();
        type When<'a> = &'a dyn Fn(u64) -> bool;
        type Record<'a> = &'a dyn Fn(u64) -> Vote;
        let cases: [(&str, Record, When); 3] = [
            ("data late", &data_late, &never),
            ("asleep", &data_early, &asleep),
            ("computed in time", &in_time_f, &never),
        ];
        for (what, v, asleep) in cases {
            let (s, fx, now) = runs_of(on_probation(t), start_of(t), end + 900, v, &never, asleep);
            assert!(now >= end, "{what}");
            assert_eq!((s.phase, outcome(&fx)), (Phase::Idle, None), "{what}");
            assert!(!goes_back(&fx), "{what}");
        }
    }

    /// Past the probation's end, while a late window that closes with
    /// nothing computed waits to be judged, silence still counts: two
    /// silent runs in a row, and back it goes, as it stopped answering. A
    /// Stop of the holder's, or a day with nothing to judge, ends it by
    /// time at the first such run.
    #[test]
    fn past_its_end_a_hang_still_waits_on_silence() {
        let late = Vote {
            closes: 2 * DAY + 19 * 3_600,
            final_at: 2 * DAY + 19 * 3_600 + 1_800,
            computed_at: None,
            root: None,
            keys: vec![KeyVote::Pending],
            ..vote(vec![])
        };
        let end = until_of(LATE);
        let data = |n: u64| Vote { input: n >= DAY + 20 * 3_600, ..late.clone() };
        let up = |_: u64| Seen::Up;
        let (s, _, now) = runs_with(on_probation(LATE), start_of(LATE), end + 3_600, &data, &up, 0);
        assert!(now > end && matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        let (s1, fx) = step(&s, Event::Tick(on_b(now + 900, None)));
        assert!(matches!(s1.phase, Phase::Probation { silent: 1, .. }) && !goes_back(&fx), "{:?}", s1.phase);
        let (s2, fx) = step(&s1, Event::Tick(on_b(now + 1_800, None)));
        assert!(goes_back(&fx), "{fx:?}");
        assert!(matches!(s2.phase, Phase::RollingBack { late: true, vote: None, .. }), "{:?}", s2.phase);
        assert_eq!(went_back(s2, now + 1_900).1, stopped_line(A, B));
        // The holder's Stop: time.
        let (s3, fx) = step(&s, Event::Tick(Facts { stopped: true, ..on_b(now + 900, None) }));
        assert_eq!((s3.phase, outcome(&fx)), (Phase::Idle, None));
        // Nothing to judge, the data never here: the first silent run past
        // the end ends it by time.
        let none = |_: u64| Vote { input: false, ..late.clone() };
        let (s, _, _) = runs_with(on_probation(LATE), start_of(LATE), end - 60, &none, &up, 0);
        assert!(matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        let (s4, fx) = step(&s, Event::Tick(on_b(end, None)));
        assert_eq!((s4.phase, outcome(&fx)), (Phase::Idle, None));
        assert!(!goes_back(&fx));
    }

    /// Silent runs count in a row only between runs that follow each
    /// other: a gap of more than 40 minutes (the computer off or asleep) or
    /// a restart of the computer since the run before starts the count
    /// again, as it starts again the time the release ran. One silent run
    /// before a suspend and a slow first answer after it are not two.
    #[test]
    fn a_suspend_or_a_restart_between_two_silent_runs_starts_the_count_again() {
        let p = on_probation(LATE);
        let (s, _) = step(&p, Event::Tick(on_b(LATE + 900, Some(B))));
        let (s, _) = step(&s, Event::Tick(on_b(LATE + 1_800, None)));
        assert!(matches!(s.phase, Phase::Probation { silent: 1, .. }), "{:?}", s.phase);
        // Asleep for two hours, then silent once while it starts.
        let (a, fx) = step(&s, Event::Tick(on_b(LATE + 1_800 + 2 * 3_600, None)));
        assert!(!goes_back(&fx) && matches!(a.phase, Phase::Probation { silent: 1, .. }), "{:?}", a.phase);
        // Restarted 14 minutes later, silent once while it starts.
        let restarted = Facts { boot: LATE + 2_640, ..on_b(LATE + 2_700, None) };
        let (b, fx) = step(&s, Event::Tick(restarted));
        assert!(!goes_back(&fx) && matches!(b.phase, Phase::Probation { silent: 1, .. }), "{:?}", b.phase);
        // Two in a row, 15 minutes apart, with no restart: back.
        assert!(goes_back(&step(&s, Event::Tick(on_b(LATE + 2_700, None))).1));
        // The same once the vote passed.
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        let (q, _) = run(&p, DAY + 3_600, Some(agreed));
        let (q, _) = step(&q, Event::Tick(on_b(DAY + 4_500, None)));
        let (q1, fx) = step(&q, Event::Tick(on_b(DAY + 4_500 + 2 * 3_600, None)));
        assert!(!goes_back(&fx) && matches!(q1.phase, Phase::Probation { silent: 1, passed: true, .. }));
    }

    // A newer release waits for the probation.

    const C: &str = "0.1.0-rc.16";
    const D: &str = "0.1.0-rc.17";

    /// `v` offered, downloaded and checked.
    fn offer(v: &str) -> Option<Candidate> {
        Some(Candidate { version: v.into(), sha256: "c".repeat(64), back: Back::Yes })
    }

    /// A run on probation at `now`, B answering, its vote's record `v`, the
    /// release `c` offered, `urgent` as 6529's list says.
    fn offered(s: &State, now: u64, v: Option<Vote>, c: Option<Candidate>, urgent: bool) -> (State, Vec<Effect>) {
        step(s, Event::Tick(Facts { vote: v.map(Box::new), candidate: c, urgent, ..on_b(now, Some(B)) }))
    }

    fn installs(fx: &[Effect]) -> Option<&str> {
        fx.iter().find_map(|e| match e {
            Effect::Install { to } => Some(to.as_str()),
            _ => None,
        })
    }

    /// A newer release offered during the probation waits for it: the
    /// release installed is checked through its first day's vote first, so
    /// a way back from the next one never lands on one nobody checked.
    #[test]
    fn a_newer_release_waits_for_the_probation() {
        let p = on_probation(LATE);
        let (s, fx) = offered(&p, LATE + 3_600, None, offer(C), false);
        assert_eq!(installs(&fx), None, "{fx:?}");
        assert!(matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        assert_eq!(waiting(&fx), Some(vote_check_line(B, final_of(1))));
        // Its vote signed and out, not yet agreed: it still waits.
        let (s, fx) = offered(&s, DAY + 3_600, Some(vote(vec![SIGNED])), offer(C), false);
        assert!(installs(&fx).is_none() && matches!(s.phase, Phase::Probation { .. }), "{fx:?}");
    }

    /// Two newer releases offered during the probation: once it ends, the
    /// newest installs, and the one between is skipped; by the vote passing
    /// or by time.
    #[test]
    fn the_newest_release_installs_once_the_probation_ends() {
        let p = on_probation(LATE);
        let (s, _) = offered(&p, LATE + 3_600, None, offer(C), false);
        let (s, fx) = offered(&s, DAY + 900, None, offer(D), false);
        assert!(installs(&fx).is_none() && matches!(s.phase, Phase::Probation { .. }), "{fx:?}");
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        let (n, fx) = offered(&s, DAY + 3_600, Some(agreed), offer(D), false);
        assert_eq!(outcome(&fx), Some((Outcome::Updated, vote_passed_line(B))));
        assert_eq!(installs(&fx), Some(D), "{fx:?}");
        assert!(matches!(n.phase, Phase::Installing { ref to, .. } if to == D), "{:?}", n.phase);
        // By time: the probation's end, the vote never agreed.
        let (n, fx) = offered(&s, until_of(LATE), Some(vote(vec![SIGNED])), offer(D), false);
        assert_eq!(installs(&fx), Some(D), "{fx:?}");
        assert!(matches!(n.phase, Phase::Installing { .. }));
    }

    /// 6529's list makes the update urgent, as a newer release marked urgent
    /// or the release installed listed unsafe: it cuts through the
    /// probation and installs at once. Not urgent, it waits.
    #[test]
    fn an_urgent_update_cuts_through_the_probation() {
        let p = on_probation(LATE);
        let (_, fx) = offered(&p, LATE + 3_600, None, offer(C), false);
        assert_eq!(installs(&fx), None);
        let (s, fx) = offered(&p, LATE + 3_600, None, offer(C), true);
        assert_eq!(installs(&fx), Some(C), "{fx:?}");
        assert!(matches!(s.phase, Phase::Installing { .. }), "{:?}", s.phase);
        // Past the 30 hours, a hang waiting to be judged doesn't hold it
        // either.
        let hung = Vote { computed_at: None, root: None, keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let (_, fx) = offered(&p, DAY + 3_600, Some(hung), offer(C), true);
        assert_eq!(installs(&fx), Some(C));
    }

    /// A vote that passes ends the probation early, also its watch for
    /// silence, when a newer release waits: it installs in the same run.
    #[test]
    fn a_passed_vote_ends_the_probation_early_for_a_newer_release() {
        let p = on_probation(LATE);
        let (s, _) = offered(&p, LATE + 3_600, None, offer(C), false);
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        let (n, fx) = offered(&s, DAY + 3_600, Some(agreed.clone()), offer(C), false);
        assert_eq!(installs(&fx), Some(C), "{fx:?}");
        assert!(DAY + 3_600 < start_of(LATE) + SILENCE_SECS && matches!(n.phase, Phase::Installing { .. }));
        // Passed with nothing newer: its silence is still watched; a newer
        // release offered then installs.
        let (q, _) = offered(&s, DAY + 3_600, Some(agreed), None, false);
        assert!(matches!(q.phase, Phase::Probation { passed: true, .. }), "{:?}", q.phase);
        let (_, fx) = offered(&q, DAY + 4_500, None, offer(C), false);
        assert_eq!(installs(&fx), Some(C), "{fx:?}");
    }

    /// The day's data was here, and then the node settled the day with no
    /// result of its own: an Ethereum server's answers that didn't pass the
    /// checks when it read them again after a restart (INPUT_INVALID with
    /// nothing computed), a format it doesn't read, a value missing. It
    /// computes nothing more that day, but the fault isn't the release's:
    /// time ends the probation. A window that closed with nothing computed
    /// and no such reason still sends it back.
    #[test]
    fn a_day_the_node_settled_with_no_result_is_not_a_hang() {
        for why in [Miss::Invalid, Miss::Other] {
            let none = Vote {
                computed_at: None,
                root: None,
                not_signed: Some(why),
                keys: vec![KeyVote::NotSigned(why)],
                ..vote(vec![])
            };
            by_time(LATE, &none);
        }
        let hung = Vote { computed_at: None, root: None, keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let never = |_: u64| false;
        let (_, fx, _) = runs(on_probation(LATE), start_of(LATE), hung.final_at + 900, &hung, &never, &never);
        assert!(goes_back(&fx), "{fx:?}");
    }

    /// An installer that ended as a passing failure (Windows Installer's
    /// codes for one) with the new release in place all the same, as when
    /// its rollback is off by policy or failed: installed, so it is
    /// watched as after any install and can go back. With the release
    /// before in place, a passing failure, as before.
    #[test]
    fn an_installer_that_failed_with_the_new_release_in_place_is_watched() {
        let (s, _) = step(&State::default(), Event::Tick(facts(0)));
        let r = Installed::RetryAfterRun("Windows Installer ended with code 1603".into());
        let ended = |installed: Option<&str>, stopped| Event::Installed {
            now: 10,
            result: r.clone(),
            stopped,
            installed: installed.map(Into::into),
        };
        let (w, fx) = step(&s, ended(Some(B), false));
        assert!(matches!(w.phase, Phase::Watching { .. }) && fx.contains(&Effect::Watch), "{:?}", w.phase);
        assert_eq!(w.tries, None);
        // The holder's Stop on file: installed, nothing to watch.
        let (st, fx) = step(&s, ended(Some(B), true));
        assert_eq!((st.phase, outcome(&fx).map(|o| o.0)), (Phase::Idle, Some(Outcome::Updated)));
        for before in [Some(A), None] {
            let (i, fx) = step(&s, ended(before, false));
            assert_eq!((i.phase, i.tries), (Phase::Idle, Some((B.into(), 1))), "{before:?}");
            assert!(!fx.contains(&Effect::Watch));
        }
    }

    /// A newer release offered at the probation's end by time doesn't skip
    /// what is still to judge then: a late window that closes with nothing
    /// computed waits on, and a second silent run in a row sends the
    /// release back. With nothing left to judge, time ends it and the
    /// newest installs.
    #[test]
    fn at_the_end_a_newer_release_waits_for_what_is_still_to_judge() {
        let end = until_of(LATE);
        // A late window, its data here from 20:00 on day 1, nothing
        // computed: still open at the end.
        let late = Vote {
            closes: 2 * DAY + 19 * 3_600,
            final_at: 2 * DAY + 19 * 3_600 + 1_800,
            computed_at: None,
            root: None,
            keys: vec![KeyVote::Pending],
            ..vote(vec![])
        };
        let data = |n: u64| Vote { input: n >= DAY + 20 * 3_600, ..late.clone() };
        let never = |_: u64| false;
        let (s, _, now) = runs_of(on_probation(LATE), start_of(LATE), end - 60, &data, &never, &never);
        assert!(now < end && matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        let (n, fx) = offered(&s, end, Some(data(end)), offer(C), false);
        assert_eq!(installs(&fx), None, "{fx:?}");
        assert!(matches!(n.phase, Phase::Probation { .. }), "{:?}", n.phase);
        // Silent just before the end, and again at it: back, not the newer
        // release.
        let (q, _) = step(&s, Event::Tick(on_b(end - 30, None)));
        let (q, fx) = step(&q, Event::Tick(Facts { candidate: offer(C), ..on_b(end, None) }));
        assert!(goes_back(&fx) && installs(&fx).is_none(), "{fx:?}");
        assert!(matches!(q.phase, Phase::RollingBack { late: true, .. }), "{:?}", q.phase);
        // Nothing left to judge at the end: the newest installs.
        let signed = vote(vec![SIGNED]);
        let (n, fx) = offered(&s, end, Some(signed), offer(C), false);
        assert_eq!(installs(&fx), Some(C), "{fx:?}");
        assert!(matches!(n.phase, Phase::Installing { .. }));
    }

    /// The release's own computation gave no result: a TDH program erred on
    /// the day's data, which the node records as the two programs not
    /// agreeing (DUAL_RUN_MISMATCH), with nothing computed. That is the
    /// release's: back at once. A server's answers that didn't pass the
    /// checks (INPUT_INVALID, nothing computed) are not: time ends it.
    #[test]
    fn a_computation_that_gave_no_result_goes_back_a_servers_bad_data_doesnt() {
        // Both are INPUT_INVALID with nothing computed, as the reports say;
        // the record's own field tells the computation's apart.
        let no_result = |compute_failed| Vote {
            computed_at: None,
            root: None,
            not_signed: Some(Miss::Invalid),
            keys: vec![KeyVote::NotSigned(Miss::Invalid)],
            compute_failed,
            ..vote(vec![])
        };
        let never = |_: u64| false;
        let failed = no_result(true);
        let (s, fx, now) = runs(on_probation(LATE), start_of(LATE), failed.final_at + 900, &failed, &never, &never);
        assert!(goes_back(&fx) && now >= failed.final_at, "{:?}", s.phase);
        assert!(matches!(s.phase, Phase::RollingBack { vote: Some(Fault::NotComputed), .. }), "{:?}", s.phase);
        assert_eq!(went_back(s, now + 60).1, vote_back_line(A, B));
        by_time(LATE, &no_result(false));
    }

    /// A newer release this updater won't install (refused here, the one it
    /// installed last and the holder left, or one over a release installed
    /// again by hand) ends nothing: an urgent list or a passed vote ends the
    /// probation only for a release that then installs.
    #[test]
    fn a_newer_release_it_wont_install_doesnt_end_the_probation() {
        let refused = Refused { version: C.into(), sha256: "c".repeat(64), why: Why::RolledBack };
        let p = State { refused: Some(refused), ..on_probation(LATE) };
        let (s, fx) = offered(&p, LATE + 3_600, None, offer(C), true);
        assert!(installs(&fx).is_none() && matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        let agreed = Vote { agreed: vec!["r".into()], ..vote(vec![SIGNED]) };
        let (q, fx) = offered(&p, DAY + 3_600, Some(agreed), offer(C), false);
        assert!(matches!(q.phase, Phase::Probation { passed: true, .. }), "{:?} {fx:?}", q.phase);
        let left = Refused { version: C.into(), sha256: "c".repeat(64), why: Why::Failed };
        let l = State { installed_last: Some(left), ..on_probation(LATE) };
        let (s, _) = offered(&l, LATE + 3_600, None, offer(C), true);
        assert!(matches!(s.phase, Phase::Probation { .. }), "{:?}", s.phase);
        // One it installs: as before.
        let (s, fx) = offered(&on_probation(LATE), LATE + 3_600, None, offer(C), true);
        assert_eq!(installs(&fx), Some(C));
        assert!(matches!(s.phase, Phase::Installing { .. }));
    }

    /// Its first day's vote sends it back, and going back would cross
    /// releases in between: it stays, still running, so the line names the
    /// vote, whose records the release before may not read, and that the
    /// next release installs by itself.
    #[test]
    fn a_vote_fault_with_no_way_back_says_the_next_release_installs_by_itself() {
        let p = State { back: Back::Between, ..on_probation(LATE) };
        let held = Vote { not_signed: Some(Miss::Mismatch), keys: vec![KeyVote::Pending], ..vote(vec![]) };
        let (s, fx) = run(&p, DAY + 3_600, Some(held));
        assert!(!goes_back(&fx) && s.phase == Phase::Idle, "{:?}", s.phase);
        assert_eq!(
            outcome(&fx),
            Some((
                Outcome::Failed,
                "0.1.0-rc.15 didn't sign the day's result, and this validator can't go back to 0.1.0-rc.14 by \
                 itself: releases came out between the two, and 0.1.0-rc.14 may not read the records 0.1.0-rc.15 \
                 keeps. This computer stays on 0.1.0-rc.15, and installs the next release by itself once it's out."
                    .into()
            ))
        );
        let other = Vote { agreed: vec!["x".into()], ..vote(vec![SIGNED]) };
        let (_, fx) = run(&p, DAY + 3_600, Some(other));
        assert!(outcome(&fx)
            .is_some_and(|(_, l)| l.starts_with("0.1.0-rc.15's result for the day differs from the network's, and")));
    }
}

/// Random runs on probation, against the rules written out once more as a
/// plain model: whatever the node's records say, however the runs come
/// (silent, stopped, after a restart of the computer, far apart) and
/// whatever the node's clock, the machine goes back, passes, waits or ends
/// exactly when the rules say, its counts and times are the rules', and its
/// state reads back after every step.
#[cfg(test)]
mod probation_props {
    use super::*;
    use proptest::prelude::*;

    const A: &str = "0.1.0-rc.14";
    const B: &str = "0.1.0-rc.15";
    const DAY: u64 = 86_400;
    const SIGNED: KeyVote = KeyVote::Signed { published: true, in_certificate: true };

    fn any_miss() -> impl Strategy<Value = Miss> {
        prop_oneof![
            Just(Miss::Mismatch),
            Just(Miss::Invalid),
            Just(Miss::Signer),
            Just(Miss::Paused),
            Just(Miss::NotGranted),
            Just(Miss::Missed),
            Just(Miss::Other),
        ]
    }

    fn any_key() -> impl Strategy<Value = KeyVote> {
        prop_oneof![
            Just(KeyVote::Pending),
            Just(SIGNED),
            (any::<bool>(), any::<bool>())
                .prop_map(|(published, in_certificate)| KeyVote::Signed { published, in_certificate }),
            any_miss().prop_map(KeyVote::NotSigned),
        ]
    }

    /// Day 1's record, any way the node could keep it: its window on time
    /// or late, the result computed at any time of it or not at all.
    fn any_vote() -> impl Strategy<Value = Vote> {
        (
            any::<bool>(),
            any::<bool>(),
            proptest::option::of(0..2 * DAY),
            proptest::option::of(prop_oneof![Just("r"), Just("x")]),
            proptest::option::of(any_miss()),
            proptest::collection::vec(any_key(), 0..3),
            prop::bool::weighted(0.15),
            proptest::collection::vec(prop_oneof![Just("r"), Just("x")], 0..2),
            prop::bool::weighted(0.2),
            prop::bool::weighted(0.2),
        )
            .prop_map(
                |(late, input, computed, root, not_signed, keys, paused, agreed, signer_refused, compute_failed)| {
                    let closes = if late { 2 * DAY } else { DAY } + 19 * 3_600;
                    Vote {
                        day: 1,
                        closes,
                        final_at: closes + 1_800,
                        input,
                        computed_at: computed.map(|t| DAY + t),
                        root: root.map(Into::into),
                        not_signed,
                        keys,
                        paused,
                        agreed: agreed.into_iter().map(Into::into).collect(),
                        signer_refused,
                        compute_failed,
                    }
                },
            )
    }

    /// What a run finds.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Seen {
        Up,
        Silent,
        Stopped,
        Booted,
    }

    /// One run: minutes since the run before, what it finds, and the
    /// node's record then.
    fn any_run() -> impl Strategy<Value = (u64, Seen, Vote)> {
        (
            prop_oneof![8 => Just(15u64), 2 => 1..300u64],
            prop_oneof![
                12 => Just(Seen::Up),
                3 => Just(Seen::Silent),
                1 => Just(Seen::Stopped),
                1 => Just(Seen::Booted),
            ],
            any_vote(),
        )
    }

    /// What a run came to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Came {
        Wait,
        Passed,
        Over,
        Back(Option<Fault>),
    }

    /// The rules, written out once more.
    #[derive(Clone, Debug)]
    struct Model {
        began: u64,
        until: u64,
        silent: u32,
        up_since: Option<u64>,
        seen: u64,
        input_seen: Option<u64>,
        passed: bool,
        /// The last record read showed a window that closes, or closed,
        /// with nothing computed while the release ran with its data here.
        hangs: bool,
    }

    fn excused(v: &Vote) -> bool {
        v.paused
            || v.keys.contains(&KeyVote::NotSigned(Miss::Paused))
            || v.keys.iter().all(|k| *k == KeyVote::NotSigned(Miss::NotGranted))
    }

    impl Model {
        /// Whether the window of `v` closed with nothing computed while the
        /// release ran with the day's data an hour or more before the close.
        fn hung(&self, v: &Vote) -> bool {
            let none_in_time = match v.computed_at {
                None => v.not_signed.is_none() || v.compute_failed,
                Some(c) => c > v.closes,
            };
            let data = self.input_seen.filter(|t| t + COMPUTE_SECS <= v.closes);
            none_in_time && data.is_some_and(|t| self.up_since.is_some_and(|u| u <= t))
        }

        fn vote(&self, v: &Vote, node: u64) -> Came {
            if excused(v) {
                return Came::Wait;
            }
            let keys: Vec<KeyVote> =
                v.keys.iter().copied().filter(|k| *k != KeyVote::NotSigned(Miss::NotGranted)).collect();
            let held = |m: Miss| v.not_signed == Some(m) || keys.contains(&KeyVote::NotSigned(m));
            if held(Miss::Mismatch) {
                return Came::Back(Some(Fault::NotSigned));
            }
            if v.computed_at.is_some() {
                if held(Miss::Invalid) {
                    return Came::Back(Some(Fault::NotSigned));
                }
                if v.signer_refused && keys.contains(&KeyVote::NotSigned(Miss::Signer)) {
                    return Came::Back(Some(Fault::NotSigned));
                }
                if let Some(r) = &v.root {
                    if v.agreed.iter().any(|a| a != r) {
                        return Came::Back(Some(Fault::OtherRoot));
                    }
                    if v.agreed.contains(r) && keys.iter().all(|k| *k == SIGNED) {
                        return Came::Passed;
                    }
                }
            }
            if node >= v.final_at && self.hung(v) {
                return Came::Back(Some(Fault::NotComputed));
            }
            Came::Wait
        }

        fn run(&mut self, wall: u64, node: u64, seen: Seen, boot: u64, v: &Vote) -> Came {
            let up = matches!(seen, Seen::Up | Seen::Booted);
            let gap = wall.saturating_sub(self.seen) > RUN_GAP_SECS;
            let booted = boot > self.seen + CLOCK_SLACK;
            self.silent = match seen {
                Seen::Silent if gap || booted => 1,
                Seen::Silent => self.silent + 1,
                _ => 0,
            };
            if self.passed {
                if wall >= self.began + SILENCE_SECS {
                    return Came::Over;
                }
                if self.silent >= PROBATION_SILENT {
                    return Came::Back(None);
                }
                self.seen = wall;
                return Came::Wait;
            }
            if self.silent >= PROBATION_SILENT {
                return Came::Back(None);
            }
            self.up_since = match seen {
                Seen::Stopped => None,
                _ if gap || booted => up.then_some(node),
                _ if up => self.up_since.or(Some(node)),
                _ => self.up_since,
            };
            self.seen = wall;
            if up && v.input {
                self.input_seen = self.input_seen.or(Some(node));
            }
            if up {
                self.hangs = !excused(v) && self.hung(v);
            }
            if wall >= self.until {
                // No record this run: a Stop, or a day with nothing to judge,
                // ends it; silence while a hang waits is the silence rule's.
                if !up {
                    return if seen == Seen::Silent && self.hangs { Came::Wait } else { Came::Over };
                }
                if excused(v) || !self.hung(v) {
                    return Came::Over;
                }
                return if node >= v.final_at { Came::Back(Some(Fault::NotComputed)) } else { Came::Wait };
            }
            if !up {
                return Came::Wait;
            }
            let came = self.vote(v, node);
            if came == Came::Passed {
                self.passed = true;
            }
            came
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1_024))]

        #[test]
        fn probation_follows_its_rules_exactly(
            began in prop_oneof![Just(1_000u64), Just(47_000), Just(72_000)],
            behind in prop_oneof![Just(0i64), Just(2 * 3_600), Just(-3_600)],
            runs in proptest::collection::vec(any_run(), 1..60),
        ) {
            let until = (began + PROBATION_SECS).max(final_of(1) + RUN_GAP_SECS);
            let phase = Phase::Probation {
                from: A.into(),
                to: B.into(),
                sha256: "b".repeat(64),
                until,
                silent: 0,
                day: Some(1),
                up_since: None,
                seen: Some(began),
                input_seen: None,
                began: Some(began),
                passed: false,
                hangs: false,
                unsent: None,
            };
            let mut s = State { phase, back: Back::Yes, ..State::default() };
            let mut m = Model {
                began,
                until,
                silent: 0,
                up_since: None,
                seen: began,
                input_seen: None,
                passed: false,
                hangs: false,
            };
            let (mut wall, mut any_input) = (began, false);
            for (gap, seen, vote) in runs {
                wall += gap * 60;
                let node = wall.saturating_add_signed(-behind);
                let up = matches!(seen, Seen::Up | Seen::Booted);
                let boot = if seen == Seen::Booted { wall - 60 } else { 0 };
                let f = Facts {
                    now: wall,
                    auto: true,
                    installed: B.into(),
                    installed_file: None,
                    candidate: None,
                    gap: Gap::Safe,
                    answering: up.then(|| B.into()),
                    stopped: seen == Seen::Stopped,
                    blocked: None,
                    finished_as_told: false,
                    no_page: false,
                    boot,
                    vote: up.then(|| Box::new(vote.clone())),
                    node_now: up.then_some(node),
                    urgent: false,
                };
                let (n, fx) = step(&s, Event::Tick(f));
                let want = m.run(wall, node, seen, boot, &vote);
                let back = fx.iter().any(|e| matches!(e, Effect::RollBack { .. }));
                let passed = fx.iter().any(|e| matches!(e, Effect::Result { line, .. } if *line == vote_passed_line(B)));
                let came = match &n.phase {
                    Phase::RollingBack { late: true, vote: None, .. } if back => Came::Back(None),
                    Phase::RollingBack { late: false, vote: Some(f), .. } if back => Came::Back(Some(*f)),
                    _ if passed => Came::Passed,
                    Phase::Idle if !back => Came::Over,
                    Phase::Probation { .. } if !back => Came::Wait,
                    p => panic!("{p:?} {fx:?}"),
                };
                prop_assert_eq!(came, want, "at {} ({:?}, node {}): {:?}", wall, seen, node, vote);
                // Beside the model, in one direction each: a day the release
                // had nothing to answer for sends it back only for silence;
                // past its end, only silence or a window with nothing
                // computed by its close, the data seen, does.
                any_input |= up && vote.input;
                if back && up && excused(&vote) {
                    prop_assert_eq!(came, Came::Back(None), "an excused day: {:?}", vote);
                }
                if back && wall >= until && came != Came::Back(None) {
                    let hangs = up && !excused(&vote) && any_input && vote.computed_at.is_none_or(|c| c > vote.closes);
                    prop_assert!(hangs, "back past the end with no hang: {:?}", vote);
                }
                // Its state reads back, whatever it holds.
                let json = serde_json::to_string(&n).unwrap();
                prop_assert_eq!(serde_json::from_str::<State>(&json).unwrap(), n.clone());
                match &n.phase {
                    Phase::Probation { silent, up_since, input_seen, passed, until: u, .. } => {
                        prop_assert_eq!((*silent, *passed, *u), (m.silent, m.passed, until));
                        if !m.passed {
                            prop_assert_eq!((*up_since, *input_seen), (m.up_since, m.input_seen));
                        }
                    }
                    // A way back's line names what sent it back.
                    Phase::RollingBack { .. } => {
                        let (c, _) = step(&n, Event::RolledBack { now: wall + 60, result: Ok(()) });
                        let Phase::Checking { line, .. } = c.phase else { panic!("{:?}", c.phase) };
                        let expect = match want {
                            Came::Back(Some(Fault::OtherRoot)) => other_root_line(A, B),
                            Came::Back(Some(_)) => vote_back_line(A, B),
                            _ => stopped_line(A, B),
                        };
                        prop_assert_eq!(line, expect);
                        break;
                    }
                    _ => break,
                }
                s = n;
            }
        }
    }
}
