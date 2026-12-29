//! The release check's alerts, in words (`docs/releases-feed.md`, "What a
//! validator does with it"; ARCHITECTURE.md §2.10).
//!
//! The node raises them (`node::updates::apply`), and node-ui's fake node
//! says the same words by calling [`desired`], so the two never drift
//! (language round 5: the fake's own copy kept round 4's words).
//!
//! | Code | Level | While |
//! | --- | --- | --- |
//! | [`UPDATE_AVAILABLE`] | AL4, a note | a newer release is out for this build |
//! | [`UPDATE_URGENT`] | AL1 | a newer release marked urgent is out |
//! | [`UNSAFE_RELEASE`] | AL1 | the list names this build's version unsafe |
//! | [`UPDATE_DEADLINE`] | AL2 | the fork horizon in force (the 6529 chain's rule set's, else this release's date) is [`HORIZON_WARN_SECS`] or less away, or has passed, and a newer release is listed ([`horizon_line`]) |
//! | [`UPDATE_DEADLINE`] | AL2 once a newer release is listed, else AL4 | within [`DEADLINE_WARN_SECS`] of the release list's deadline for a version below its `min_supported` |
//!
//! One `UPDATE_DEADLINE` at a time: the earlier date's, the horizon's on a
//! tie.
//!
//! The horizon says nothing until then (owner, rc.25: the date-first note
//! of the 11 days before, "signs until … 1 Dec", read as confusing), and
//! nothing at all while no newer release is listed. Then it is one line,
//! the owner's words, which name the release to update to.
//!
//! The list's deadline is 6529's own, operational: it needs the holder
//! only once there is something to install (language round 5: "Install
//! the next release … It's on 6529.io/validator" and "Needs you" before
//! any newer release existed). Until then it is a note that says when the
//! next release comes.
//!
//! Each alert is what is true and the one thing to do (docs/ui-words.md):
//! why a release is unsafe or urgent comes from the list; what Pause
//! signing does, and how a release installs, is the Update page's and
//! Help's to explain.

use crate::status::UpdateView;
use crate::types::AlertLevel;

/// A newer release is out (AL4).
pub const UPDATE_AVAILABLE: &str = "UPDATE_AVAILABLE";
/// A newer release marked urgent is out (AL1).
pub const UPDATE_URGENT: &str = "UPDATE_URGENT";
/// This build's version is listed unsafe (AL1).
pub const UNSAFE_RELEASE: &str = "UNSAFE_RELEASE";
/// This build's fork horizon is near or past with a newer release listed
/// (AL2), or the list's deadline is near (AL2 with a newer release listed,
/// else AL4).
pub const UPDATE_DEADLINE: &str = "UPDATE_DEADLINE";
/// Every code this module's alerts use.
pub const CODES: [&str; 4] = [UPDATE_AVAILABLE, UPDATE_URGENT, UNSAFE_RELEASE, UPDATE_DEADLINE];

/// How long before the list's deadline [`UPDATE_DEADLINE`] is raised: 11
/// days, as the page's update strip (UI-SPEC §11).
pub const DEADLINE_WARN_SECS: u64 = 11 * 86_400;

/// How long before this build's fork horizon [`UPDATE_DEADLINE`] is
/// raised, once a newer release is listed: 48 hours (owner, rc.25).
pub const HORIZON_WARN_SECS: u64 = 48 * 3_600;

/// Where the Pause button is, as the page names this machine's page
/// (views.js machine): the This Mac page on a Mac, the This PC page on
/// Windows, and the validator's page elsewhere.
pub const PAUSE_WHERE: &str = if cfg!(target_os = "macos") {
    "on the This Mac page"
} else if cfg!(windows) {
    "on the This PC page"
} else {
    "on the validator's page"
};

/// `Tue 1 Dec 2026` for a Unix time (UTC).
pub fn day_words(t: u64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days = i64::try_from(t / 86_400).unwrap_or(0);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let weekday = DAYS[usize::try_from(days.rem_euclid(7)).unwrap_or(0)];
    format!("{weekday} {d} {} {y}", MONTHS[usize::try_from(m - 1).unwrap_or(0)])
}

/// A cycle day as `Sat 14 Nov 2026`.
pub fn date_words(day: u32) -> String {
    day_words(u64::from(day) * 86_400)
}

/// The download page as people type it: `6529.io/validator`.
fn page(v: &UpdateView) -> &str {
    v.download_url.trim_start_matches("https://").trim_end_matches('/')
}

/// `text` as a sentence of its own: a capital first letter and one period
/// at the end (the list's reasons come in either form).
fn sentence(text: &str) -> String {
    let t = text.trim().trim_end_matches('.');
    let mut c = t.chars();
    match c.next() {
        Some(f) => format!("{}{}.", f.to_uppercase(), c.as_str()),
        None => String::new(),
    }
}

/// `text` as a clause in brackets: a small first letter, no period (a
/// list's reason reads "fixes a crash …" or "Fixes a crash …").
fn clause(text: &str) -> String {
    let t = text.trim().trim_end_matches('.');
    let mut c = t.chars();
    match c.next() {
        Some(f) => format!("{}{}", f.to_lowercase(), c.as_str()),
        None => String::new(),
    }
}

/// A version as the alerts name it: `1.0.1`, or `0.27.0, a test version,`
/// for a test release: a release candidate, or any release below 1.0 (the
/// page's rule, releases::Version::is_test).
fn named(version: &str) -> String {
    if releases::Version::parse(version).is_ok_and(|v| v.is_test()) {
        format!("{version}, a test version,")
    } else {
        version.to_string()
    }
}

/// Give the day first. The page uses it to match the alert to the node.
/// For a cutoff within the day, include the first second the reader excludes.
pub fn horizon_words(at: u64) -> String {
    let day = day_words(at);
    if at.is_multiple_of(86_400) {
        day
    } else {
        format!("{day} at {:02}:{:02}:{:02}", at / 3600 % 24, at / 60 % 60, at % 60)
    }
}

/// The fork horizon's one line (owner, rc.25), or `None`: only when
/// `horizon`, the time this validator stops reading Ethereum (the
/// Ethereum fork horizon in force: the chain's rule, else this release's
/// date; `None` on a test network), is [`HORIZON_WARN_SECS`] or less away
/// at `now`, or has passed,
/// and the list names a newer release that it doesn't list unsafe itself.
/// `validator update check` says the same line.
pub fn horizon_line(v: &UpdateView, horizon: Option<u64>, now: u64) -> Option<String> {
    let at = horizon.filter(|h| now.saturating_add(HORIZON_WARN_SECS) >= *h)?;
    let latest = v.latest.as_deref().filter(|l| v.newer && v.latest_unsafe.is_none() && !l.is_empty())?;
    // `named`'s closing comma would stand before the colon.
    let newer = named(latest);
    let newer = newer.trim_end_matches(',');
    if !at.is_multiple_of(86_400) {
        let when = horizon_words(at);
        let (read, sign) =
            if now < at { ("stops", "Daily signing stops then.") } else { ("stopped", "Daily signing has stopped.") };
        return Some(format!(
            "Update to {newer}. This validator {read} reading Ethereum on {when} UTC. {sign} \
             It can vote until a block needs missing Ethereum data."
        ));
    }
    let day = day_words(at);
    // The coordinator's ruling (rc.25): a node that can't compute the
    // horizon day stops following the chain at the block that applies it.
    Some(if now < at {
        format!(
            "Update to {newer}: this validator stops reading Ethereum on {day}. From then it makes no daily \
             signatures and stops following the chain."
        )
    } else {
        format!(
            "Update to {newer}: this validator stopped reading Ethereum on {day}. It makes no daily signatures and \
             has stopped following the chain."
        )
    })
}

/// [`horizon_line`] when it is the [`UPDATE_DEADLINE`] that [`desired`]
/// raises: not while the list's own deadline, before the horizon, is within
/// [`DEADLINE_WARN_SECS`] (then that deadline's words), until the horizon
/// passes. Past it the horizon's line always wins (rc.25 review). The CLI
/// takes it from here; the page reads the node's alert.
pub fn horizon_alert(v: &UpdateView, horizon: Option<u64>, now: u64) -> Option<String> {
    let h = horizon?;
    let line = horizon_line(v, Some(h), now)?;
    let listed = now < h && v.deadline_unix.is_some_and(|d| d < h && now.saturating_add(DEADLINE_WARN_SECS) >= d);
    (!listed).then_some(line)
}

/// A newer release that installs by itself, named, for the deadline's
/// alert at `now`: installed and waiting for Windows' restart, installing
/// after the day's vote, or, once the update comes first
/// ([`UpdateView::vote_first`]), with no vote to wait for.
fn installs_words(v: &UpdateView, latest: &str, now: u64) -> String {
    let a = v.auto.as_ref();
    match a.and_then(|a| a.waiting_for.as_deref()).and_then(crate::sm::auto::restart_for) {
        Some(to) => format!("{to} is installed. Restart Windows to finish installing it."),
        None if a.is_some_and(|a| a.state == crate::status::AUTO_INSTALLING) => {
            format!("This validator is installing {latest} by itself now.")
        }
        None if a.and_then(|a| a.waiting_for.as_deref()) == Some(crate::install::INSTALL_SOON) => {
            format!("This validator installs {latest} by itself within 15 minutes.")
        }
        None if !v.vote_first(now) => format!("This validator installs {latest} by itself."),
        None => format!("This validator installs {latest} by itself, after the day's vote."),
    }
}

/// The release Windows' restart finishes, while it is still to come
/// (whatever the switch says).
fn restart_to(v: &UpdateView) -> Option<&str> {
    v.auto
        .as_ref()
        .and_then(|a| a.waiting_for.as_deref())
        .and_then(crate::sm::auto::restart_for)
        .filter(|t| *t != v.current)
}

/// Installing now, with no restart to wait for.
fn installing_now(v: &UpdateView) -> bool {
    v.auto.as_ref().is_some_and(|a| a.state == crate::status::AUTO_INSTALLING && a.waiting_for.is_none())
}

/// What follows the updater's sentence while it is busy: how long its
/// check takes, but for its line after Windows restarted, which gives its
/// own time.
fn check_takes(w: &str) -> &'static str {
    if w.starts_with("Windows has restarted, and ") {
        ""
    } else {
        " The check takes up to 10 minutes."
    }
}

/// The updater's sentence while it goes back, or checks the release
/// before ([`UpdateView::busy_else`]); not Windows' restart to finish going
/// back, which is a step.
fn busy_line(v: &UpdateView) -> Option<&str> {
    let w = v.auto.as_ref().filter(|_| v.busy_else())?.waiting_for.as_deref()?;
    (!w.starts_with(crate::sm::auto::BACK_RESTART_WAIT)).then_some(w)
}

/// The alerts `v` calls for at `now`, with `horizon` the time this build
/// stops reading Ethereum (mainnet; `None` on a test network): each with
/// its level, code and words.
pub fn desired(v: &UpdateView, horizon: Option<u64>, now: u64) -> Vec<(AlertLevel, &'static str, String)> {
    let mut out = Vec::new();
    let latest = v.latest.as_deref().unwrap_or("");
    let cur = &v.current;
    let page = page(v);
    if let Some(why) = &v.unsafe_reason {
        // One instruction on every screen. 6529 can't pause a validator
        // from outside (D153): the holder does, and until then it keeps
        // signing (language round 5: "6529 can't pause your validator for
        // you, so … keeps signing" read as the unsafe version running on
        // while the holder is away).
        // A newest release listed unsafe itself is no fix.
        let fix = if v.newer && v.latest_unsafe.is_none() {
            format!("install {latest} from {page}")
        } else {
            format!("install a fixed release once it's on {page}")
        };
        // Past its horizon it makes no daily signatures, but it may still
        // vote on the chain until the block that applies the horizon's day:
        // never "keeps signing" or "signs nothing" (rc.25 review); the pause
        // stays the first step.
        let words = if horizon.is_some_and(|h| now >= h) {
            format!(
                "6529 lists {cur}, the release this validator runs, as unsafe. {} It has stopped reading \
                 Ethereum, so it makes no daily signatures. Press Pause signing {PAUSE_WHERE} (or run validator \
                 pause) now, then {fix}.",
                sentence(why)
            )
        } else {
            format!(
                "6529 lists {cur}, the release this validator runs, as unsafe. {} It keeps signing until you press \
                 Pause signing {PAUSE_WHERE} (or run validator pause), or {fix}.",
                sentence(why)
            )
        };
        out.push((AlertLevel::AL1, UNSAFE_RELEASE, words));
    }
    // A release that installs by itself gets no hand step (docs/releases-feed.md
    // section 10); the levels stay what the alerts book allows.
    let by_itself = v.installs_by_itself();
    // The updater went back from it here: no step either, until this
    // release no longer signs: past the list's deadline, or past the
    // horizon, when its daily signatures stop.
    let passed = [v.deadline_unix, horizon].into_iter().flatten().min().is_some_and(|d| now >= d);
    let went_back = v.went_back() && !passed;
    // Only the horizon stops the daily signatures (no code stops them at
    // the list's deadline): the words say "makes no daily signatures" from
    // it alone, never "signs nothing" (it may still vote on the chain).
    let stopped = horizon.is_some_and(|h| now >= h);
    // Past the horizon no day's vote comes to wait for: it installs by
    // itself, with no "after the day's vote" (rc.25); nor once the update
    // comes first (past the list's deadline, or the chain stopped as this
    // release is too old: UpdateView::vote_first, 0.31.1).
    let itself = || {
        let w = v.by_itself_words(now);
        if stopped {
            w.replace(", after the day's vote.", ".")
        } else {
            w
        }
    };
    // A newest release 6529's list marks unsafe itself is nothing to
    // install: its note below, never an install step.
    if v.newer && v.severity.as_deref() == Some("urgent") && v.latest_unsafe.is_none() {
        let why = v.reason.as_deref().map(|r| format!(" ({})", clause(r))).unwrap_or_default();
        // No step for the holder (it installs by itself and no restart
        // waits, the updater went back from it, or it is busy with the
        // release before): a note, until this release no longer signs.
        let quiet = (v.urgent_without_step() && !passed) || (by_itself && installing_now(v));
        let busy = v.auto.as_ref().and_then(|a| a.waiting_for.as_deref()).filter(|_| v.busy_else());
        // "Until then" follows a step or an install, never the check. Past
        // this release's horizon it makes no daily signatures; past either
        // date Update now is sooner.
        let until = if stopped { "makes no daily signatures" } else { "keeps signing" };
        // Installing now, or installed with Windows' restart to come: no
        // "install it now", which it already is.
        let installing = v.auto.as_ref().is_some_and(|a| a.state == crate::status::AUTO_INSTALLING);
        // A restart only the holder can do comes first: Windows' to finish
        // the install (whatever the switch says) or a way back, or this
        // computer's.
        let restart = v.restart_step();
        let step = if let Some((t, _)) = restart {
            let t = t.strip_suffix(&format!(" Until then this computer runs {cur}.")).unwrap_or(&t);
            format!("{t} Until then {cur} {until}.")
        } else if by_itself && passed && !installing {
            format!("{} Until then {cur} {until}. Update now from the Update page.", itself())
        } else if by_itself {
            format!("{} Until then {cur} {until}.", itself())
        } else if let Some(w) = busy {
            format!("{w}{}", check_takes(w))
        } else if went_back {
            format!("{} Until then {cur} keeps signing.", crate::status::went_back_words(latest))
        } else if stopped {
            // Urgent is one phrase past the horizon (coordinator, rc.25).
            format!("Update now. Until then {cur} {until}.")
        } else {
            format!("Install it from {page} as soon as you can. Until then {cur} {until}.")
        };
        out.push((
            if quiet { AlertLevel::AL4 } else { AlertLevel::AL1 },
            UPDATE_URGENT,
            format!("{} is an urgent update{why}. {step}", named(latest)),
        ));
    } else if v.newer && v.installs_by_itself() {
        // Automatic updates install it (docs/releases-feed.md section 10).
        out.push((
            AlertLevel::AL4,
            UPDATE_AVAILABLE,
            format!("Validator {} is available. {}", named(latest), itself()),
        ));
    } else if let Some(to) = restart_to(v).filter(|_| v.newer) {
        // Installed, Windows' restart to come, whatever the switch says.
        out.push((
            AlertLevel::AL4,
            UPDATE_AVAILABLE,
            format!(
                "Validator {} is available. {to} is installed. Restart Windows to finish installing it.",
                named(latest)
            ),
        ));
    } else if let Some(why) = v.latest_unsafe.as_deref().filter(|_| v.newer) {
        // The newest release itself listed unsafe: nothing installs it.
        out.push((
            AlertLevel::AL4,
            UPDATE_AVAILABLE,
            format!("Validator {} is listed as unsafe, so it isn't installed. {}", named(latest), sentence(why)),
        ));
    } else if v.newer {
        // Beside the horizon's line, never "when it suits you" (rc.25
        // review).
        let when = if horizon_alert(v, horizon, now).is_some() { "" } else { " when it suits you" };
        out.push((
            AlertLevel::AL4,
            UPDATE_AVAILABLE,
            format!("Validator {} is available. Install it from {page}{when}.", named(latest)),
        ));
    }
    // The build's own horizon, by its one rule (horizon_line), and the
    // list's deadline, each on its own. One UPDATE_DEADLINE: the earlier
    // date's, the horizon's on a tie (horizon_alert).
    let stops = horizon_alert(v, horizon, now);
    let listed = v.deadline_unix.filter(|d| now.saturating_add(DEADLINE_WARN_SECS) >= *d && stops.is_none());
    if let Some(line) = stops {
        out.push((AlertLevel::AL2, UPDATE_DEADLINE, line));
    }
    // The list's deadline, for a version below its min_supported.
    if let Some(at) = listed {
        let reason = v.deadline_reason.clone();
        let day = day_words(at);
        let past = now >= at;
        // Why this release stops: the list's reason, or, with none, that
        // 6529 stops supporting it, with no claim about Ethereum (the
        // list's `deadline`: "when versions below min_supported stop being
        // fit to run", docs/releases-feed.md).
        let why = match (&reason, past) {
            (Some(r), _) => sentence(r),
            (None, false) => format!("{cur} stops being supported on {day}."),
            (None, true) => format!("{cur} has not been supported since {day}."),
        };
        // Listed unsafe itself, the newest release is nothing to install.
        let (level, words) = match (v.newer && v.latest_unsafe.is_none(), past) {
            // Nothing for the holder to do before the date: a note, as
            // the page gives no step (docs/releases-feed.md section 10).
            // Windows' restart to finish the install, whatever the
            // switch says: the step.
            (true, _) if restart_to(v).is_some() => {
                (AlertLevel::AL2, format!("{} {why}", installs_words(v, latest, now)))
            }
            (true, false) if by_itself => (AlertLevel::AL4, format!("{} {why}", installs_words(v, latest, now))),
            // Installing now, or the updater going back or checking the
            // release before: nothing for the holder to do, a note.
            (true, true) if by_itself && installing_now(v) => {
                (AlertLevel::AL4, format!("{} {why}", installs_words(v, latest, now)))
            }
            (true, true) if busy_line(v).is_some() => (
                AlertLevel::AL4,
                format!("{}{} {why}", busy_line(v).unwrap_or_default(), check_takes(busy_line(v).unwrap_or_default())),
            ),
            // Past the date Update now is sooner. No word of signing: no
            // code stops it at the list's deadline.
            (true, true) if by_itself => (
                AlertLevel::AL2,
                format!(
                    "{} {why}{}",
                    installs_words(v, latest, now),
                    if v.auto.as_ref().is_some_and(|a| a.state == crate::status::AUTO_INSTALLING) {
                        ""
                    } else {
                        " Update now from the Update page."
                    }
                ),
            ),
            // The updater goes back, or checks the release before after
            // an install that failed: its sentence, no step.
            (true, false) if busy_line(v).is_some() => (
                AlertLevel::AL4,
                format!("{}{} {why}", busy_line(v).unwrap_or_default(), check_takes(busy_line(v).unwrap_or_default())),
            ),
            (true, false) if went_back => {
                (AlertLevel::AL4, format!("{} {why}", crate::status::went_back_words(latest)))
            }
            // With no reason, the date is the whole of it.
            (true, false) if reason.is_none() => {
                (AlertLevel::AL2, format!("Install {latest} from {page} before {day}."))
            }
            (true, false) => (AlertLevel::AL2, format!("Install {latest} from {page} before {day}. {why}")),
            (true, true) => (AlertLevel::AL2, format!("Install {latest} from {page} now. {why}")),
            // Nothing to install yet: a note of when the next release
            // comes, never "Needs you".
            (false, false) => (
                AlertLevel::AL4,
                format!(
                    "{} Install it once it's on {page}.",
                    match &reason {
                        Some(_) => format!("6529 publishes the next release before {day}. {why}"),
                        None => format!("{why} 6529 publishes the next release before then."),
                    }
                ),
            ),
            (false, true) => (AlertLevel::AL4, format!("{why} Install the next release once it's on {page}.")),
        };
        out.push((level, UPDATE_DEADLINE, words));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.31.1: past the list's deadline, or while the chain stopped as this
    /// release is too old to follow it, the update comes first: the node's
    /// words say it installs by itself with no "after the day's vote",
    /// before the deadline and with the chain running they do, and it keeps
    /// signing until then either way.
    #[test]
    fn once_the_update_comes_first_no_vote_is_waited_for() {
        use crate::status::{AutoView, AUTO_WAITING};
        let now = DEC_1 + 600;
        let auto = Some(AutoView { on: true, state: AUTO_WAITING.into(), ..AutoView::default() });
        let base =
            UpdateView { newer: true, severity: Some("urgent".into()), reason: Some("A fix.".into()), auto, ..view() };
        let words = |v: &UpdateView| desired(v, None, now).into_iter().map(|d| d.2).collect::<Vec<_>>().join(" | ");
        // Past the deadline: no vote to wait for, in the deadline's alert
        // and the urgent one.
        let past = UpdateView { deadline_unix: Some(DEC_1), ..base.clone() };
        assert!(!past.vote_first(now));
        let w = words(&past);
        assert!(w.contains("This validator installs 0.1.1 by itself."), "{w}");
        assert!(!w.contains("after the day's vote"), "{w}");
        assert_eq!(past.by_itself_words(now), "This validator installs it by itself.");
        // The chain stopped as this release is too old, no deadline: the same.
        let old = UpdateView { release_too_old: true, ..base.clone() };
        assert!(!old.vote_first(now));
        assert!(!words(&old).contains("after the day's vote"), "{}", words(&old));
        assert_eq!(old.by_itself_words(now), "This validator installs it by itself.");
        // Before the deadline, the chain running: after the day's vote.
        let before = UpdateView { deadline_unix: Some(DEC_1 + 86_400), ..base };
        assert!(before.vote_first(now));
        assert!(words(&before).contains("by itself, after the day's vote."), "{}", words(&before));
        assert_eq!(before.by_itself_words(now), "This validator installs it by itself, after the day's vote.");
    }

    /// A list's deadline in these tests: Tue 1 Dec 2026.
    const DEC_1: u64 = 1_796_083_200;
    /// This build's horizon in these tests: Fri 15 Jan 2027
    /// (eth::scan::MAINNET_HORIZON from rc.25).
    const JAN_15: u64 = 1_799_971_200;
    const HOUR: u64 = 3_600;

    fn view() -> UpdateView {
        UpdateView {
            state: crate::status::Verdict::Available,
            check: true,
            url: "https://6529.io/validator/releases.json".into(),
            current: "0.1.0-rc.5".into(),
            listed: true,
            channel: "test".into(),
            latest: Some("0.1.1".into()),
            newer: true,
            severity: Some("normal".into()),
            download_url: "https://6529.io/validator".into(),
            ..UpdateView::default()
        }
    }

    /// A version below the list's `min_supported`, its deadline [`DEC_1`]
    /// with no reason given.
    fn listed() -> UpdateView {
        UpdateView { deadline_unix: Some(DEC_1), ..view() }
    }

    #[test]
    fn days_are_written_as_people_read_them() {
        assert_eq!(day_words(DEC_1), "Tue 1 Dec 2026");
        assert_eq!(day_words(0), "Thu 1 Jan 1970");
        assert_eq!(day_words(1_709_251_199), "Thu 29 Feb 2024");
        assert_eq!(date_words(20_771), "Sat 14 Nov 2026");
    }

    #[test]
    fn a_newer_release_is_a_note_and_an_urgent_one_an_al1() {
        let early = DEC_1 - 30 * 86_400;
        let w = desired(&listed(), Some(JAN_15), early);
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].0, w[0].1), (AlertLevel::AL4, UPDATE_AVAILABLE));
        assert_eq!(
            w[0].2,
            "Validator 0.1.1, a test version, is available. Install it from 6529.io/validator when it suits you."
        );
        // With automatic updates installing it, it says so.
        let auto =
            crate::status::AutoView { on: true, state: crate::status::AUTO_WAITING.into(), ..Default::default() };
        let w = desired(&UpdateView { auto: Some(auto), ..listed() }, Some(JAN_15), early);
        assert_eq!(
            w[0].2,
            "Validator 0.1.1, a test version, is available. This validator installs it by itself, after the day's vote."
        );
        // Urgent, and a deadline: no hand step while it installs by itself,
        // so a note.
        let auto =
            crate::status::AutoView { on: true, state: crate::status::AUTO_WAITING.into(), ..Default::default() };
        let urgent = UpdateView { severity: Some("urgent".into()), auto: Some(auto.clone()), ..listed() };
        let w = desired(&urgent, Some(JAN_15), early);
        assert_eq!((w[0].0, w[0].1), (AlertLevel::AL4, UPDATE_URGENT));
        assert!(
            w[0].2.contains("is an urgent update")
                && w[0].2.contains("This validator installs it by itself, after the day's vote.")
                && !w[0].2.contains("as soon")
        );
        // Installed, and Windows' restart waits: the step, and the urgent
        // alert again.
        let restart = crate::status::AutoView {
            on: true,
            state: crate::status::AUTO_INSTALLING.into(),
            waiting_for: Some(crate::sm::auto::restart_wait("0.1.1")),
            ..Default::default()
        };
        let r = desired(
            &UpdateView { severity: Some("urgent".into()), auto: Some(restart.clone()), ..listed() },
            Some(JAN_15),
            early,
        );
        assert_eq!((r[0].0, r[0].1), (AlertLevel::AL1, UPDATE_URGENT));
        assert!(r[0].2.contains("Restart Windows to finish installing 0.1.1."), "{}", r[0].2);
        assert!(!r[0].2.contains("after the day's vote"), "{}", r[0].2);
        let r = desired(&UpdateView { auto: Some(restart.clone()), ..listed() }, Some(JAN_15), DEC_1 - 86_400);
        assert!(r
            .iter()
            .find(|a| a.1 == UPDATE_DEADLINE)
            .unwrap()
            .2
            .starts_with("0.1.1 is installed. Restart Windows"));
        assert_eq!(
            r.iter().find(|a| a.1 == UPDATE_AVAILABLE).unwrap().2,
            "Validator 0.1.1, a test version, is available. 0.1.1 is installed. Restart Windows to finish \
             installing it."
        );
        // Past this release's date while it installs now, or while the
        // updater checks the release before: nothing to do, a note.
        let installing =
            crate::status::AutoView { on: true, state: crate::status::AUTO_INSTALLING.into(), ..Default::default() };
        let p = desired(&UpdateView { auto: Some(installing), ..listed() }, Some(JAN_15), DEC_1 + 60);
        let d = p.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4, "{}", d.2);
        assert!(d.2.starts_with("This validator is installing 0.1.1 by itself now."), "{}", d.2);
        let checking = crate::status::AutoView {
            on: true,
            state: crate::status::AUTO_INSTALLING.into(),
            waiting_for: Some("Going back to 0.1.0-rc.5, because 0.1.1 didn't run properly.".into()),
            ..Default::default()
        };
        let p = desired(&UpdateView { auto: Some(checking), ..listed() }, Some(JAN_15), DEC_1 + 60);
        let d = p.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4, "{}", d.2);
        assert!(d.2.contains("The check takes up to 10 minutes."), "{}", d.2);
        // Turned off with Windows' restart to come: the restart, the step.
        let off = crate::status::AutoView {
            on: false,
            state: crate::status::AUTO_OFF.into(),
            waiting_for: Some(crate::sm::auto::restart_wait("0.1.1")),
            ..Default::default()
        };
        let p = desired(&UpdateView { auto: Some(off.clone()), ..listed() }, Some(JAN_15), DEC_1 - 86_400);
        let d = p.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        assert!(d.2.starts_with("0.1.1 is installed. Restart Windows to finish installing it."), "{}", d.2);
        let p =
            desired(&UpdateView { severity: Some("urgent".into()), auto: Some(off), ..listed() }, Some(JAN_15), early);
        assert!(
            p[0].2.contains("Restart Windows to finish installing 0.1.1.") && !p[0].2.contains("as soon"),
            "{}",
            p[0].2
        );
        // Past the list's date: the urgent alert again, and Update now is
        // sooner; it keeps signing, as no code stops it there.
        let late = desired(&urgent, Some(JAN_15), DEC_1 + 60);
        let l = late.iter().find(|a| a.1 == UPDATE_URGENT).unwrap();
        assert_eq!(l.0, AlertLevel::AL1);
        assert!(l.2.contains("Until then 0.1.0-rc.5 keeps signing. Update now from the Update page."), "{}", l.2);
        // Past the horizon it makes no daily signatures.
        let gone = desired(&urgent, Some(JAN_15), JAN_15 + 60);
        let g = gone.iter().find(|a| a.1 == UPDATE_URGENT).unwrap();
        assert!(
            g.2.contains("Until then 0.1.0-rc.5 makes no daily signatures. Update now from the Update page."),
            "{}",
            g.2
        );
        assert!(!g.2.contains("keeps signing") && !g.2.contains("signs nothing"), "{}", g.2);
        // A deadline while the updater checks the release before, after an
        // install that failed: its sentence, a note.
        let checking = crate::status::AutoView {
            on: true,
            state: crate::status::AUTO_INSTALLING.into(),
            waiting_for: Some("Checking that 0.1.0-rc.5 still runs, because 0.1.1 couldn't be installed.".into()),
            refused: Some(crate::status::AutoRefusedView {
                version: "0.1.1".into(),
                why: crate::status::AUTO_FAILED.into(),
            }),
            ..Default::default()
        };
        let c = desired(&UpdateView { auto: Some(checking), ..listed() }, Some(JAN_15), DEC_1 - 86_400);
        let d = c.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4);
        assert!(d.2.starts_with("Checking that 0.1.0-rc.5 still runs, because 0.1.1 couldn't be installed. The check takes up to 10 minutes."), "{}", d.2);
        let due = desired(&UpdateView { auto: Some(auto.clone()), ..listed() }, Some(JAN_15), DEC_1 - 86_400);
        let d = due.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        // Nothing for the holder to do before the date: a note.
        assert_eq!(d.0, AlertLevel::AL4);
        // Past it, the step: Update now is sooner. No signing claim.
        let past = desired(&UpdateView { auto: Some(auto), ..listed() }, Some(JAN_15), DEC_1 + 60);
        let p = past.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(p.0, AlertLevel::AL2);
        assert!(p.2.ends_with("Update now from the Update page.") && !p.2.contains("signs"), "{}", p.2);
        // One the updater went back from: a note too, with its words.
        let back = crate::status::AutoView {
            on: true,
            state: crate::status::AUTO_IDLE.into(),
            refused: Some(crate::status::AutoRefusedView {
                version: "0.1.1".into(),
                why: crate::status::AUTO_ROLLED_BACK.into(),
            }),
            ..Default::default()
        };
        let went = desired(&UpdateView { auto: Some(back.clone()), ..listed() }, Some(JAN_15), DEC_1 - 86_400);
        let g = went.iter().find(|a| a.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(g.0, AlertLevel::AL4);
        assert!(g.2.starts_with("This validator went back from 0.1.1, so it doesn't install it by itself."), "{}", g.2);
        // Urgent and gone back from, or the updater busy with the release
        // before: no step, so a note; past this release's date, the urgent
        // alert at its level again.
        let back_urgent = UpdateView { severity: Some("urgent".into()), auto: Some(back.clone()), ..listed() };
        let w = desired(&back_urgent, Some(JAN_15), early);
        assert!(w.iter().all(|a| a.1 != UPDATE_AVAILABLE), "{w:?}");
        let note = w.iter().find(|a| a.1 == UPDATE_URGENT).unwrap();
        assert_eq!(note.0, AlertLevel::AL4);
        assert!(note.2.contains("This validator went back from 0.1.1") && !note.2.contains("as soon"), "{}", note.2);
        let busy = UpdateView {
            severity: Some("urgent".into()),
            auto: Some(crate::status::AutoView {
                on: true,
                state: crate::status::AUTO_INSTALLING.into(),
                waiting_for: Some("Going back to 0.1.0-rc.5, because 0.1.1 didn't run properly.".into()),
                ..Default::default()
            }),
            ..listed()
        };
        let w = desired(&busy, Some(JAN_15), early);
        assert_eq!((w[0].0, w[0].1), (AlertLevel::AL4, UPDATE_URGENT));
        assert!(w[0].2.contains("Going back to 0.1.0-rc.5") && w[0].2.contains("The check takes up to 10 minutes."));
        let late = desired(&back_urgent, Some(JAN_15), DEC_1 + 60);
        assert_eq!(late.iter().find(|a| a.1 == UPDATE_URGENT).map(|a| a.0), Some(AlertLevel::AL1));
        assert!(
            d.2 == "This validator installs 0.1.1 by itself, after the day's vote. 0.1.0-rc.5 stops being supported \
                    on Tue 1 Dec 2026.",
            "{}",
            d.2
        );
        let mut rc = listed();
        rc.latest = Some("0.1.1-rc.1".into());
        let w = desired(&rc, Some(JAN_15), early);
        assert!(w[0].2.starts_with("Validator 0.1.1-rc.1, a test version, is available."), "{}", w[0].2);
        let mut u = listed();
        u.severity = Some("urgent".into());
        u.reason = Some("it fixes a crash when Tor restarts".into());
        let w = desired(&u, Some(JAN_15), early);
        assert_eq!(w.len(), 1, "urgent replaces the note");
        assert_eq!((w[0].0, w[0].1), (AlertLevel::AL1, UPDATE_URGENT));
        assert_eq!(
            w[0].2,
            "0.1.1, a test version, is an urgent update (it fixes a crash when Tor restarts). Install it from \
             6529.io/validator as soon as you can. Until then 0.1.0-rc.5 keeps signing."
        );
        // Nothing newer: nothing.
        let mut cur = listed();
        cur.newer = false;
        cur.latest = Some("0.1.0-rc.5".into());
        assert!(desired(&cur, Some(JAN_15), early).is_empty());
    }

    #[test]
    fn an_unsafe_release_is_an_al1_even_with_nothing_newer() {
        let mut u = view();
        u.newer = false;
        u.unsafe_reason = Some("it can sign the wrong day's root.".into());
        let w = desired(&u, None, 0);
        assert_eq!(w.len(), 1);
        assert_eq!((w[0].0, w[0].1), (AlertLevel::AL1, UNSAFE_RELEASE));
        assert_eq!(
            w[0].2,
            format!(
                "6529 lists 0.1.0-rc.5, the release this validator runs, as unsafe. It can sign the wrong day's root. \
                 It keeps signing until you press Pause signing {PAUSE_WHERE} (or run validator pause), or install \
                 a fixed release once it's on 6529.io/validator."
            )
        );
        // Past the horizon it makes no daily signatures, but may still vote:
        // the pause first, then the fix; never "keeps signing" or "signs
        // nothing".
        let mut late = view();
        late.unsafe_reason = Some("it can sign the wrong day's root.".into());
        let w = desired(&late, Some(JAN_15), JAN_15 + 60);
        let x = w.iter().find(|a| a.1 == UNSAFE_RELEASE).unwrap();
        assert_eq!(x.0, AlertLevel::AL1);
        assert_eq!(
            x.2,
            format!(
                "6529 lists 0.1.0-rc.5, the release this validator runs, as unsafe. It can sign the wrong day's root. \
                 It has stopped reading Ethereum, so it makes no daily signatures. Press Pause signing {PAUSE_WHERE} \
                 (or run validator pause) now, then install 0.1.1 from 6529.io/validator."
            )
        );
    }

    /// The list's deadline needs the holder only once a newer release is
    /// listed (language round 5: "Needs you: Install the next release …
    /// It's on 6529.io/validator" before any was). Its words and levels are
    /// those it had before rc.25, when the horizon shared them.
    #[test]
    fn the_lists_deadline_alert_starts_11_days_before_and_needs_you_only_with_a_release_to_install() {
        let v = listed();
        assert!(desired(&v, Some(JAN_15), DEC_1 - 12 * 86_400).iter().all(|w| w.1 != UPDATE_DEADLINE));
        let w = desired(&v, Some(JAN_15), DEC_1 - 11 * 86_400);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        // With no reason given, the date alone: no claim about Ethereum.
        assert_eq!(d.2, "Install 0.1.1 from 6529.io/validator before Tue 1 Dec 2026.");
        // Nothing newer yet: a note, with when the next release comes.
        let mut none = listed();
        none.newer = false;
        none.latest = Some("0.1.0-rc.5".into());
        let w = desired(&none, Some(JAN_15), DEC_1 - 10 * 86_400);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4);
        assert_eq!(
            d.2,
            "0.1.0-rc.5 stops being supported on Tue 1 Dec 2026. 6529 publishes the next release before then. \
             Install it once it's on 6529.io/validator."
        );
        // The list's own, earlier deadline, with its reason.
        let mut early = listed();
        early.newer = false;
        early.deadline_unix = Some(DEC_1 - 5 * 86_400);
        early.deadline_reason = Some("0.1.0-rc.5 signs late on the new boundary".into());
        let w = desired(&early, Some(JAN_15), DEC_1 - 15 * 86_400);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4);
        assert_eq!(
            d.2,
            "6529 publishes the next release before Thu 26 Nov 2026. 0.1.0-rc.5 signs late on the new boundary. \
             Install it once it's on 6529.io/validator."
        );
        // After it.
        let w = desired(&v, Some(JAN_15), DEC_1 + 60);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        assert_eq!(
            d.2,
            "Install 0.1.1 from 6529.io/validator now. 0.1.0-rc.5 has not been supported since Tue 1 Dec 2026."
        );
        // No word of Ethereum in the list's deadline, before or after it.
        for now in [DEC_1 - 86_400, DEC_1 + 60] {
            for v in [&v, &none] {
                let w = desired(v, Some(JAN_15), now);
                let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
                assert!(!d.2.contains("Ethereum") && !d.2.contains("upgrade"), "{}", d.2);
            }
        }
        let w = desired(&none, Some(JAN_15), DEC_1 + 60);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4, "nothing to install yet, even after the day");
        // A test network has no horizon and no list deadline.
        assert!(desired(&view(), None, DEC_1).iter().all(|w| w.1 != UPDATE_DEADLINE));
    }

    #[test]
    fn an_ethereum_cutoff_during_the_day_gives_the_exact_second() {
        let v = view();
        let at = 1_800_974_423;
        assert_eq!(horizon_alert(&v, Some(at), at - HORIZON_WARN_SECS - 1), None);
        let time = "Tue 26 Jan 2027 at 14:40:23 UTC";
        for now in [at - HORIZON_WARN_SECS, at - 1, at, at + 1] {
            let line = horizon_alert(&v, Some(at), now).unwrap();
            let verb = if now < at { "stops" } else { "stopped" };
            assert!(line.contains(&format!("{verb} reading Ethereum on {time}.")), "{line}");
            assert!(line.contains("until a block needs"), "{line}");
            let alerts = desired(&v, Some(at), now);
            let mut matching = alerts.iter().filter(|a| a.1 == UPDATE_DEADLINE);
            assert_eq!(matching.next(), Some(&(AlertLevel::AL2, UPDATE_DEADLINE, line)));
            assert!(matching.next().is_none());
        }
        for (seconds, clock) in [(1, "00:00:01"), (60, "00:01:00"), (86_399, "23:59:59")] {
            let at = JAN_15 + seconds;
            assert!(horizon_line(&v, Some(at), at).unwrap().contains(&format!("at {clock} UTC.")));
        }
        let unlisted = UpdateView { newer: false, ..view() };
        assert_eq!(horizon_line(&unlisted, Some(at), at), None);
        assert_eq!(horizon_line(&v, None, at), None);
    }

    /// The horizon's one line (owner, rc.25): from 48 hours before it with a
    /// newer release listed, the same whatever automatic updates do; past
    /// the date, in the past tense.
    #[test]
    fn the_horizon_is_one_line_from_48_hours_before_with_a_newer_release() {
        assert_eq!(day_words(JAN_15), "Fri 15 Jan 2027");
        let before = "Update to 0.1.1, a test version: this validator stops reading Ethereum on Fri 15 Jan 2027. \
                      From then it makes no daily signatures and stops following the chain.";
        let after = "Update to 0.1.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027. \
                     It makes no daily signatures and has stopped following the chain.";
        let v = view();
        // 49 hours before, and any time earlier: nothing about it.
        for now in [JAN_15 - 49 * HOUR, JAN_15 - 48 * HOUR - 1, JAN_15 - 11 * 86_400] {
            assert!(desired(&v, Some(JAN_15), now).iter().all(|w| w.1 != UPDATE_DEADLINE), "{now}");
            assert_eq!(horizon_line(&v, Some(JAN_15), now), None);
        }
        // From 48 hours before: the line, AL2, beside the newer release's
        // note.
        for now in [JAN_15 - 48 * HOUR, JAN_15 - HOUR, JAN_15 - 1] {
            let w = desired(&v, Some(JAN_15), now);
            let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
            assert_eq!((d.0, d.2.as_str()), (AlertLevel::AL2, before), "{now}");
            assert_eq!(horizon_line(&v, Some(JAN_15), now).as_deref(), Some(before));
            // The newer release's note, without "when it suits you".
            assert_eq!(
                w.iter().find(|w| w.1 == UPDATE_AVAILABLE).unwrap().2,
                "Validator 0.1.1, a test version, is available. Install it from 6529.io/validator."
            );
        }
        // From the date on: the past tense.
        for now in [JAN_15, JAN_15 + 60, JAN_15 + 30 * 86_400] {
            let w = desired(&v, Some(JAN_15), now);
            let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
            assert_eq!((d.0, d.2.as_str()), (AlertLevel::AL2, after), "{now}");
        }
        // The same line while the release installs by itself, waits for
        // Windows' restart, or was gone back from.
        let auto = |state: &str, waiting_for: Option<String>| crate::status::AutoView {
            on: true,
            state: state.into(),
            waiting_for,
            ..Default::default()
        };
        for a in [
            auto(crate::status::AUTO_WAITING, None),
            auto(crate::status::AUTO_INSTALLING, None),
            auto(crate::status::AUTO_INSTALLING, Some(crate::sm::auto::restart_wait("0.1.1"))),
            crate::status::AutoView {
                refused: Some(crate::status::AutoRefusedView {
                    version: "0.1.1".into(),
                    why: crate::status::AUTO_ROLLED_BACK.into(),
                }),
                ..auto(crate::status::AUTO_IDLE, None)
            },
        ] {
            let w = desired(&UpdateView { auto: Some(a), ..view() }, Some(JAN_15), JAN_15 - HOUR);
            let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
            assert_eq!((d.0, d.2.as_str()), (AlertLevel::AL2, before));
        }
        // A test version is named as the other alerts name it.
        let mut rc = view();
        rc.latest = Some("0.1.1-rc.1".into());
        assert_eq!(
            horizon_line(&rc, Some(JAN_15), JAN_15 + 60).unwrap(),
            "Update to 0.1.1-rc.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027. It \
             makes no daily signatures and has stopped following the chain."
        );
        // Past the date, an urgent update says Update now: this release
        // makes no daily signatures until then.
        let urgent = UpdateView { severity: Some("urgent".into()), ..view() };
        let w = desired(&urgent, Some(JAN_15), JAN_15 + 60);
        let u = &w.iter().find(|w| w.1 == UPDATE_URGENT).unwrap().2;
        assert!(u.contains("Until then 0.1.0-rc.5 makes no daily signatures."), "{u}");
        assert!(u.contains("Update now") && !u.contains("as soon as you can") && !u.contains("signs nothing"), "{u}");
        assert_eq!(w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap().2, after);
    }

    /// The list's deadline before the horizon wins only until the horizon:
    /// past it, the horizon's line, and the newer release's note never says
    /// "when it suits you" (rc.25 review: deadline 10 Jan, 15 Jan 05:00).
    #[test]
    fn past_the_horizon_its_line_wins_over_an_earlier_list_deadline() {
        let mut l = view();
        l.deadline_unix = Some(JAN_15 - 5 * 86_400);
        let now = JAN_15 + 5 * HOUR;
        let line = horizon_line(&l, Some(JAN_15), now).unwrap();
        assert_eq!(horizon_alert(&l, Some(JAN_15), now).as_deref(), Some(line.as_str()));
        let w = desired(&l, Some(JAN_15), now);
        let d: Vec<_> = w.iter().filter(|w| w.1 == UPDATE_DEADLINE).collect();
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].2, line);
        assert!(
            line.starts_with(
                "Update to 0.1.1, a test version: this validator stopped reading Ethereum on Fri 15 Jan 2027."
            ),
            "{line}"
        );
        let a = w.iter().find(|w| w.1 == UPDATE_AVAILABLE).unwrap();
        assert_eq!(a.2, "Validator 0.1.1, a test version, is available. Install it from 6529.io/validator.");
        assert!(w.iter().all(|w| !w.2.contains("when it suits you")), "{w:?}");
        // An hour before the horizon the list's deadline still wins.
        assert_eq!(horizon_alert(&l, Some(JAN_15), JAN_15 - HOUR), None);
    }

    /// No newer release, or only one listed unsafe itself: nothing about the
    /// horizon at all, before or after it. A test network has none.
    #[test]
    fn the_horizon_says_nothing_without_a_newer_release() {
        let mut none = view();
        none.newer = false;
        none.latest = Some("0.1.0-rc.5".into());
        let mut bad = view();
        bad.latest_unsafe = Some("it can sign the wrong day's root".into());
        for now in [JAN_15 - 11 * 86_400, JAN_15 - 47 * HOUR, JAN_15 - HOUR, JAN_15, JAN_15 + 30 * 86_400] {
            assert!(desired(&none, Some(JAN_15), now).is_empty(), "{now}");
            assert!(desired(&bad, Some(JAN_15), now).iter().all(|w| w.1 != UPDATE_DEADLINE), "{now}");
            assert_eq!(horizon_line(&none, Some(JAN_15), now), None);
            assert_eq!(horizon_line(&bad, Some(JAN_15), now), None);
            assert!(desired(&view(), None, now).iter().all(|w| w.1 != UPDATE_DEADLINE), "{now}");
        }
    }

    /// The list's deadline keeps its own words; it and the horizon no longer
    /// share one date. One UPDATE_DEADLINE: the earlier date's, the
    /// horizon's on a tie.
    #[test]
    fn the_lists_deadline_and_the_horizon_stay_apart() {
        let mut l = view();
        l.deadline_reason = Some("0.1.0-rc.5 signs late on the new boundary".into());
        // The list's deadline before the horizon: its words, then "now",
        // within 48 hours of the horizon too.
        l.deadline_unix = Some(JAN_15 - 5 * 86_400);
        let w = desired(&l, Some(JAN_15), JAN_15 - 6 * 86_400);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        assert_eq!(
            d.2,
            "Install 0.1.1 from 6529.io/validator before Sun 10 Jan 2027. 0.1.0-rc.5 signs late on the new boundary."
        );
        let w = desired(&l, Some(JAN_15), JAN_15 - HOUR);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        assert_eq!(d.2, "Install 0.1.1 from 6529.io/validator now. 0.1.0-rc.5 signs late on the new boundary.");
        assert_eq!(horizon_alert(&l, Some(JAN_15), JAN_15 - HOUR), None);
        assert!(horizon_line(&l, Some(JAN_15), JAN_15 - HOUR).is_some());
        // The list's deadline after the horizon: its own words until the
        // horizon is 48 hours away, never the horizon's date; then the
        // horizon's line, and past it too.
        l.deadline_unix = Some(JAN_15 + 5 * 86_400);
        let w = desired(&l, Some(JAN_15), JAN_15 - 3 * 86_400);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL2);
        assert_eq!(
            d.2,
            "Install 0.1.1 from 6529.io/validator before Wed 20 Jan 2027. 0.1.0-rc.5 signs late on the new boundary."
        );
        for now in [JAN_15 - HOUR, JAN_15 + 60] {
            let w = desired(&l, Some(JAN_15), now);
            assert_eq!(w.iter().filter(|w| w.1 == UPDATE_DEADLINE).count(), 1);
            let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
            assert_eq!(d.2, horizon_line(&l, Some(JAN_15), now).unwrap());
            assert_eq!(horizon_alert(&l, Some(JAN_15), now), horizon_line(&l, Some(JAN_15), now));
        }
        // The same day: the horizon's line.
        l.deadline_unix = Some(JAN_15);
        let w = desired(&l, Some(JAN_15), JAN_15 - HOUR);
        let line = horizon_line(&l, Some(JAN_15), JAN_15 - HOUR).unwrap();
        assert_eq!(w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap().2, line);
        // With nothing newer listed, the list's note as before, whatever
        // the horizon.
        l.newer = false;
        l.latest = Some("0.1.0-rc.5".into());
        let w = desired(&l, Some(JAN_15), JAN_15 - HOUR);
        let d = w.iter().find(|w| w.1 == UPDATE_DEADLINE).unwrap();
        assert_eq!(d.0, AlertLevel::AL4);
        assert_eq!(
            d.2,
            "6529 publishes the next release before Fri 15 Jan 2027. 0.1.0-rc.5 signs late on the new boundary. \
             Install it once it's on 6529.io/validator."
        );
    }

    /// Every release below 1.0 is a test release (the page's rule), the
    /// plain numbers from 0.27.0 too.
    #[test]
    fn a_release_below_1_0_is_named_a_test_version() {
        assert_eq!(named("0.27.0"), "0.27.0, a test version,");
        assert_eq!(named("0.27.1"), "0.27.1, a test version,");
        assert_eq!(named("0.1.0-rc.5"), "0.1.0-rc.5, a test version,");
        assert_eq!((named("1.0.1"), named("development")), ("1.0.1".to_string(), "development".to_string()));
    }
}
