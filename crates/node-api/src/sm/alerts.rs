//! The alerts book as a machine: every alert the node holds, by id, and
//! what raises, ends, acknowledges and keeps each one across a restart.
//!
//! The rules come from each code's row in [`crate::alerts`]:
//!
//! - A **raise** of a new id adds it and logs one line. A raise of an id
//!   held already takes the new words; a Condition or Watcher also takes the
//!   new level, every other kind only a more urgent one (logged again, and
//!   no longer acknowledged).
//! - A **clear** ends a Condition, Watcher, Day or Holder alert, or a Record
//!   with a clean-up; any other clear is illegal and changes nothing.
//! - A **success** ([`Event::Succeeded`]) ends a Retry alert once every
//!   subject it was raised about has succeeded. The shell sends one for each
//!   success, so most end nothing. An ended Retry goes quiet first: hidden,
//!   and dropped with its cleared line only after [`Cfg::quiet`]. A failure
//!   that comes back meanwhile brings it back as it was, with no new line and
//!   its first time, so a failure that comes and goes is one alert, not a
//!   raise and a clear at every pass.
//! - **Days** ([`Event::Days`]), once per pass, ends the day alerts whose
//!   day has moved past their step.
//! - **Start**: every alert is saved. After a restart the Condition, Watcher,
//!   Retry and Day alerts are *stale*: not served, never needing the holder,
//!   until their owner raises them again, when they keep their first time
//!   (so "held for a day" survives restarts). Stale alerts not raised again
//!   go at their owner's first verdict, or [`Cfg::stale_grace`] after the
//!   start. The earlier start's notes go; Holder alerts and Records stay.
//! - At most [`Cfg::cap`] alerts: stale ones go first, then acknowledged
//!   ones, then Records from the least urgent and oldest. A held Condition,
//!   Watcher or Holder alert goes last.
//!
//! [`step`] is pure: no I/O, no clock, no locks. The node's `Core::alert`
//! and its siblings are the shell: they log the [`Effect::Log`] lines, save
//! the book on [`Effect::Persist`], and report [`Effect::Illegal`] through
//! [`crate::sm::illegal`].

use crate::alerts::{needs_you, spec, AlertCode, EndsAt, Kind, Spec};
use crate::types::{Alert, AlertLevel};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The machine's name in the transition log and in illegal-move reports.
pub const MACHINE: &str = "alerts";

/// The transition log's version of this machine's encoding.
pub const VERSION: u32 = 1;

/// How many alerts are kept.
pub const ALERTS_KEPT: usize = 512;

/// How long an ended Retry stays quiet before it is dropped: half an hour.
pub const QUIET: u64 = 30 * 60;

/// How long after a start a stale alert waits to be raised again: two hours,
/// since a day waiting for its data raises its alert an hour after it began
/// waiting, and a restart begins that hour again.
pub const STALE_GRACE: u64 = 2 * 3600;

/// The machine's fixed settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// How many alerts are kept.
    pub cap: usize,
    /// Seconds after a start that a stale alert may still be raised again.
    pub stale_grace: u64,
    /// Seconds an ended Retry stays quiet before it is dropped.
    #[serde(default = "quiet")]
    pub quiet: u64,
}

fn quiet() -> u64 {
    QUIET
}

impl Default for Cfg {
    fn default() -> Cfg {
        Cfg { cap: ALERTS_KEPT, stale_grace: STALE_GRACE, quiet: QUIET }
    }
}

/// One alert held.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// `<code>:<day>` or `<code>`.
    pub id: String,
    /// Level.
    pub level: AlertLevel,
    /// Its code.
    pub code: String,
    /// The day it is about, if any.
    pub cycle_day: Option<u32>,
    /// Plain words.
    pub message: String,
    /// Protocol time it was first raised.
    pub raised_unix: u64,
    /// Whether the holder acknowledged it.
    pub acknowledged: bool,
    /// What a Retry alert was raised about (the jobs, the keys); it ends
    /// once each of them has succeeded.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub subjects: BTreeSet<String>,
    /// Held over a restart and not raised again since.
    #[serde(default)]
    pub stale: bool,
    /// A Retry whose attempt worked, since when: hidden, and dropped once
    /// quiet for [`Cfg::quiet`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quiet_since: Option<u64>,
}

impl Entry {
    /// Shown in the status: neither held over a restart nor gone quiet.
    pub fn shown(&self) -> bool {
        !self.stale && self.quiet_since.is_none()
    }
}

/// The book: what the node holds, saved whole as `alerts.json`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    /// By id.
    pub by_id: BTreeMap<String, Entry>,
    /// Protocol time of this start of the node.
    #[serde(default)]
    pub started_unix: u64,
}

/// How far a day has gone, as the alerts about it need to know.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DayStage {
    /// The day waits for its input (OPEN, CLOSED, COMPUTING).
    Waiting,
    /// Past that, and its signing window is open.
    Signing,
    /// Past that: signed or not, its certificate not out yet.
    Live,
    /// Its certificate is out (CERTIFIED).
    Past,
    /// Final for good (FROZEN), or no longer held.
    Gone,
}

/// What this start of the node found, raised as a StartNote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// Its code (`STORE`).
    pub code: String,
    /// Its level.
    pub level: AlertLevel,
    /// The day it is about, if any.
    pub day: Option<u32>,
    /// Plain words.
    pub message: String,
}

/// What happens to the book.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// An owner raises `code`.
    Raise {
        /// The code.
        code: String,
        /// Its level.
        level: AlertLevel,
        /// The day it is about, if any.
        day: Option<u32>,
        /// What a Retry is about (a job, a key), if anything.
        subject: Option<String>,
        /// Plain words.
        message: String,
    },
    /// An owner says `code` no longer holds.
    Clear {
        /// The code.
        code: String,
        /// The day, if any.
        day: Option<u32>,
    },
    /// An attempt that a Retry alert may be about succeeded.
    Succeeded {
        /// The code.
        code: String,
        /// The day, if any.
        day: Option<u32>,
        /// What succeeded (a job, a key).
        subject: Option<String>,
    },
    /// Once per pass: the stage of each day an alert is about.
    Days {
        /// By day.
        stages: BTreeMap<u32, DayStage>,
    },
    /// The holder acknowledged `id`.
    Acknowledge {
        /// The alert's id.
        id: String,
    },
    /// The node started, with the book it saved and what this start found.
    Start {
        /// The saved book.
        reloaded: Book,
        /// This start's notes.
        notes: Vec<Note>,
    },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// One line in the log at the alert's level: raised, or raised to a more
    /// urgent level.
    Log {
        /// The alert's level.
        level: AlertLevel,
        /// The line.
        line: String,
    },
    /// One line in the log: an alert ended.
    Cleared {
        /// The alert's level.
        level: AlertLevel,
        /// The line.
        line: String,
    },
    /// Save the book.
    Persist,
    /// The status changed.
    Changed,
    /// An event the table has no row for.
    Illegal {
        /// The alert as it was (`Record ROSTER:20765`, `absent ROSTER`).
        from: String,
        /// The event.
        event: String,
    },
}

/// An alert's id: `<code>:<day>` or `<code>`.
pub fn id_of(code: &str, day: Option<u32>) -> String {
    match day {
        Some(d) => format!("{code}:{d}"),
        None => code.to_string(),
    }
}

fn tag(l: AlertLevel) -> &'static str {
    match l {
        AlertLevel::AL1 => "AL1",
        AlertLevel::AL2 => "AL2",
        AlertLevel::AL3 => "AL3",
        AlertLevel::AL4 => "AL4",
    }
}

/// The row of a held alert, at its level now.
pub fn row_of(a: &Entry) -> Option<Spec> {
    spec(AlertCode::parse(&a.code)?, a.cycle_day, a.level)
}

fn kind_of(a: &Entry) -> Option<Kind> {
    row_of(a).map(|r| r.kind)
}

fn describe(a: Option<&Entry>, id: &str) -> String {
    match a {
        None => format!("absent {id}"),
        Some(a) => match kind_of(a) {
            Some(k) => format!("{k:?} {id}"),
            None => format!("unknown {id}"),
        },
    }
}

fn raised_line(a: &Entry) -> Effect {
    Effect::Log { level: a.level, line: format!("alert {} {}: {}", tag(a.level), a.id, a.message) }
}

fn cleared_line(a: &Entry, why: &str) -> Effect {
    Effect::Cleared { level: a.level, line: format!("alert {} {} {why}", tag(a.level), a.id) }
}

/// One step of the book.
pub fn step(cfg: &Cfg, mut s: Book, e: Event, now: u64) -> (Book, Vec<Effect>) {
    let mut fx = Vec::new();
    match e {
        Event::Raise { code, level, day, subject, message } => {
            raise(cfg, &mut s, &code, level, day, subject, message, now, &mut fx)
        }
        Event::Clear { code, day } => clear(&mut s, &id_of(&code, day), &mut fx),
        Event::Succeeded { code, day, subject } => succeeded(&mut s, &id_of(&code, day), subject, now, &mut fx),
        Event::Days { stages } => days(cfg, &mut s, &stages, now, &mut fx),
        Event::Acknowledge { id } => {
            if let Some(a) = s.by_id.get_mut(&id).filter(|a| a.shown() && !a.acknowledged) {
                a.acknowledged = true;
                fx.extend([Effect::Persist, Effect::Changed]);
            }
        }
        Event::Start { reloaded, notes } => {
            s = start(cfg, reloaded, notes, now, &mut fx);
        }
    }
    (s, fx)
}

#[allow(clippy::too_many_arguments)]
fn raise(
    cfg: &Cfg,
    s: &mut Book,
    code: &str,
    level: AlertLevel,
    day: Option<u32>,
    subject: Option<String>,
    message: String,
    now: u64,
    fx: &mut Vec<Effect>,
) {
    let id = id_of(code, day);
    let row = AlertCode::parse(code).and_then(|c| spec(c, day, level));
    if row.is_none() {
        let when = day.map(|d| format!(" about day {d}")).unwrap_or_default();
        fx.push(Effect::Illegal {
            from: describe(s.by_id.get(&id), &id),
            event: format!("Raise {code} at {}{when}", tag(level)),
        });
    }
    let Some(a) = s.by_id.get_mut(&id) else {
        let a = Entry {
            id: id.clone(),
            level,
            code: code.to_string(),
            cycle_day: day,
            message,
            raised_unix: now,
            acknowledged: false,
            subjects: subject.into_iter().collect(),
            stale: false,
            quiet_since: None,
        };
        fx.push(raised_line(&a));
        s.by_id.insert(id, a);
        fx.extend([Effect::Persist, Effect::Changed]);
        evict(cfg, s, fx);
        return;
    };
    let mut persist = false;
    let mut changed = false;
    // Its attempt failed again before the quiet time ran out: back as it
    // was, with no new line.
    if a.quiet_since.take().is_some() {
        changed = true;
    }
    if a.stale {
        // What it was about before the restart may never run again: it is
        // about what raised it now.
        a.stale = false;
        a.subjects.clear();
        persist = true;
        changed = true;
    }
    // Subjects need no save: a restart starts them again.
    if let Some(sub) = subject {
        a.subjects.insert(sub);
    }
    let replaces = matches!(row.map(|r| r.kind), Some(Kind::Condition | Kind::Watcher));
    let note = row.is_some_and(|r| r.kind == Kind::StartNote);
    // Two of this start's notes with one id (the store's repairs): both said.
    if note && !a.message.contains(&message) {
        a.message = format!("{} {message}", a.message);
        changed = true;
    }
    // A less urgent raise of the same id never takes the words of a more
    // urgent one (a key's passing error beside another key's refused vote).
    if !note && a.message != message && (replaces || level <= a.level) {
        a.message = message;
        changed = true;
    }
    if a.level != level {
        let rises = level < a.level;
        if replaces || rises {
            a.level = level;
            persist = true;
            changed = true;
            if rises {
                a.acknowledged = false;
                fx.push(raised_line(a));
            }
        }
    }
    if persist {
        fx.push(Effect::Persist);
    }
    if changed || persist {
        fx.push(Effect::Changed);
    }
}

fn remove(s: &mut Book, id: &str, why: &str, fx: &mut Vec<Effect>) {
    if let Some(a) = s.by_id.remove(id) {
        if !a.stale {
            fx.push(cleared_line(&a, why));
            fx.push(Effect::Changed);
        }
        fx.push(Effect::Persist);
    }
}

fn clear(s: &mut Book, id: &str, fx: &mut Vec<Effect>) {
    let Some(a) = s.by_id.get(id) else { return };
    let allowed = a.stale
        || match row_of(a) {
            Some(r) => matches!(r.kind, Kind::Condition | Kind::Watcher | Kind::Day | Kind::Holder) || r.clean_up,
            // A code this build doesn't know (an older book): its owner may end it.
            None => true,
        };
    if !allowed {
        fx.push(Effect::Illegal { from: describe(Some(a), id), event: "Clear".into() });
        return;
    }
    remove(s, id, "cleared", fx);
}

fn succeeded(s: &mut Book, id: &str, subject: Option<String>, now: u64, fx: &mut Vec<Effect>) {
    let Some(a) = s.by_id.get_mut(id) else { return };
    if !(a.stale || kind_of(a) == Some(Kind::Retry)) {
        return;
    }
    if let Some(sub) = &subject {
        a.subjects.remove(sub);
    }
    if !(subject.is_none() || a.subjects.is_empty()) {
        return;
    }
    if a.stale {
        // Held over a restart, and its attempt works now: over.
        return remove(s, id, "cleared", fx);
    }
    if a.quiet_since.is_none() {
        a.quiet_since = Some(now);
        fx.push(Effect::Changed);
    }
}

fn days(cfg: &Cfg, s: &mut Book, stages: &BTreeMap<u32, DayStage>, now: u64, fx: &mut Vec<Effect>) {
    let ended: Vec<String> = s
        .by_id
        .values()
        .filter(|a| {
            let Some(stage) = a.cycle_day.and_then(|d| stages.get(&d)) else { return false };
            match row_of(a).and_then(|r| r.ends_at) {
                Some(EndsAt::NotWaiting) => *stage > DayStage::Waiting,
                Some(EndsAt::NotSigning) => *stage > DayStage::Signing,
                Some(EndsAt::Past) => *stage >= DayStage::Past,
                Some(EndsAt::Gone) => *stage == DayStage::Gone,
                None => false,
            }
        })
        .map(|a| a.id.clone())
        .collect();
    for id in ended {
        remove(s, &id, "cleared: its day moved on", fx);
    }
    // Retries whose attempt has worked for the quiet time: ended.
    let settled: Vec<String> = s
        .by_id
        .values()
        .filter(|a| a.quiet_since.is_some_and(|q| now >= q.saturating_add(cfg.quiet)))
        .map(|a| a.id.clone())
        .collect();
    for id in settled {
        if let Some(a) = s.by_id.get_mut(&id) {
            a.quiet_since = None;
        }
        remove(s, &id, "cleared", fx);
    }
    if now >= s.started_unix.saturating_add(cfg.stale_grace) {
        let stale: Vec<String> = s.by_id.values().filter(|a| a.stale).map(|a| a.id.clone()).collect();
        for id in stale {
            remove(s, &id, "dropped: not raised again since the restart", fx);
        }
    }
}

/// rc.10's books hold two cases under other codes: SIGNER_STATE for a daily
/// report that wasn't signed, and NOT_GRANTED for an authorization from a
/// wallet without TDH. They have codes of their own now.
fn migrate(a: &mut Entry) {
    let to = if a.code == "SIGNER_STATE" && a.message.starts_with("This validator couldn't sign its daily report") {
        AlertCode::ReportUnsigned
    } else if a.code == "NOT_GRANTED" && a.message.contains("holds no TDH") {
        AlertCode::NoTdh
    } else if a.code == "NOT_GRANTED" && a.message.contains("but that authorization does not count") {
        AlertCode::NotCounted
    } else {
        return;
    };
    a.code = to.as_str().to_string();
    a.id = id_of(&a.code, a.cycle_day);
}

fn start(cfg: &Cfg, reloaded: Book, notes: Vec<Note>, now: u64, fx: &mut Vec<Effect>) -> Book {
    let mut s = Book { by_id: BTreeMap::new(), started_unix: now };
    for (_, mut a) in reloaded.by_id {
        migrate(&mut a);
        match kind_of(&a) {
            // This start's notes replace them; a code or level this release
            // has no row for (an older book) can never end: both go.
            Some(Kind::StartNote) | None => continue,
            Some(Kind::Condition | Kind::Watcher | Kind::Retry | Kind::Day) => a.stale = true,
            Some(Kind::Holder | Kind::Record) => a.stale = false,
        }
        s.by_id.insert(a.id.clone(), a);
    }
    for n in notes {
        raise(cfg, &mut s, &n.code, n.level, n.day, None, n.message, now, fx);
    }
    evict(cfg, &mut s, fx);
    fx.extend([Effect::Persist, Effect::Changed]);
    s
}

fn evict(cfg: &Cfg, s: &mut Book, fx: &mut Vec<Effect>) {
    while s.by_id.len() > cfg.cap {
        // A held Condition, Watcher or Holder alert is what the node knows
        // now: it goes last.
        let held_now =
            |a: &Entry| a.shown() && matches!(kind_of(a), Some(Kind::Condition | Kind::Watcher | Kind::Holder));
        let victim = s
            .by_id
            .values()
            .min_by_key(|a| {
                let record = kind_of(a) == Some(Kind::Record);
                (held_now(a), a.shown(), !a.acknowledged, !record, std::cmp::Reverse(a.level), a.raised_unix)
            })
            .map(|a| a.id.clone());
        let Some(id) = victim else { return };
        let why = format!("dropped: the book keeps {} alerts", cfg.cap);
        remove(s, &id, &why, fx);
    }
}

/// An alert as the status and `GET /api/v1/alerts` give it.
pub fn served(a: &Entry, now: u64) -> Alert {
    let mut out = Alert {
        id: a.id.clone(),
        level: a.level,
        code: a.code.clone(),
        cycle_day: a.cycle_day,
        message: a.message.clone(),
        raised_unix: a.raised_unix,
        acknowledged: a.acknowledged,
        needs_you: None,
        keys: vec![],
    };
    out.needs_you = Some(needs_you(&out, now));
    out
}

fn sorted(mut v: Vec<Alert>) -> Vec<Alert> {
    v.sort_by(|a, b| a.level.cmp(&b.level).then(b.raised_unix.cmp(&a.raised_unix)).then(a.id.cmp(&b.id)));
    v
}

/// The status's `alerts`: open (not acknowledged), not stale, the most
/// urgent first, the newest first within a level, each with `needs_you`.
pub fn view(_cfg: &Cfg, s: &Book, now: u64) -> Vec<Alert> {
    sorted(s.by_id.values().filter(|a| a.shown() && !a.acknowledged).map(|a| served(a, now)).collect())
}

/// `GET /api/v1/alerts`: every alert that is not stale, acknowledged ones
/// too, in the same order.
pub fn all(_cfg: &Cfg, s: &Book, now: u64) -> Vec<Alert> {
    sorted(s.by_id.values().filter(|a| a.shown()).map(|a| served(a, now)).collect())
}

impl Book {
    /// Whether an alert with `code` (any day) is held and not stale.
    pub fn has_code(&self, code: &str) -> bool {
        self.by_id.values().any(|a| a.code == code && a.shown())
    }

    /// The words of alert `id`, when it is held.
    pub fn message_of(&self, id: &str) -> Option<&str> {
        self.by_id.get(id).map(|a| a.message.as_str())
    }

    /// The level of alert `id`, when it is held.
    pub fn level_of(&self, id: &str) -> Option<AlertLevel> {
        self.by_id.get(id).map(|a| a.level)
    }
}

/// The alerts that differ between two books, for the transition log: each
/// id with its entry before and after (`None` when absent).
pub fn changes(before: &Book, after: &Book) -> Vec<(String, Option<Entry>, Option<Entry>)> {
    let ids: BTreeSet<&String> = before.by_id.keys().chain(after.by_id.keys()).collect();
    ids.into_iter()
        .filter_map(|id| {
            let (b, a) = (before.by_id.get(id), after.by_id.get(id));
            (b != a).then(|| (id.clone(), b.cloned(), a.cloned()))
        })
        .collect()
}

#[cfg(test)]
mod tests;
