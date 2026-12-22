//! The shared shell side of every state machine: [`illegal`], its queue for
//! the driver, and the transition log's lines.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The tracing target of every line written here: the WARN line of an
/// illegal move and the DEBUG lines of the transition log.
pub const TARGET: &str = "sm";

/// The alert the node raises for the moves [`take_illegal`] hands it: AL3,
/// one entry a day (`ILLEGAL_TRANSITION:<day>`) in the node's alerts book.
pub const ILLEGAL_TRANSITION: &str = "ILLEGAL_TRANSITION";

/// How many different moves the queue keeps until the driver takes them.
/// A report that finds it full is counted in [`Taken::lost`].
pub const QUEUE_LIMIT: usize = 64;

/// The same move is written to the log at most once in this long; the next
/// line says how many reports it left out.
const LOG_GAP: Duration = Duration::from_secs(600);

/// How many moves the log remembers for [`LOG_GAP`]; past it, it forgets
/// them all and writes each one again once.
const LOGGED_LIMIT: usize = 256;

/// One move a machine's table had no row for: the machine, the state it was
/// in and the event, each as the machine names them (the variant's name, or
/// [`json`] of the value). The state was left as it was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Illegal {
    /// The machine, as its module names it: `join`, `connect`, `cycle`.
    pub machine: String,
    /// The state it was in.
    pub from: String,
    /// The event it had no row for.
    pub event: String,
    /// How many times this move was reported since the driver last took it.
    pub count: u64,
}

impl fmt::Display for Illegal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: no row for {} in {}", self.machine, self.event, self.from)?;
        if self.count > 1 {
            write!(f, " ({} times)", self.count)?;
        }
        Ok(())
    }
}

/// What [`take_illegal`] hands the driver.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Taken {
    /// The moves reported since the last take, oldest first.
    pub moves: Vec<Illegal>,
    /// Reports of new moves the queue did not keep because it was full.
    pub lost: u64,
}

/// The queue and the log's memory, as a value, so its rules can be tested
/// apart from the process's one copy.
#[derive(Default)]
struct Book {
    queue: VecDeque<Illegal>,
    lost: u64,
    /// For each move: when its last line was written, and the reports since.
    logged: HashMap<(String, String, String), (Instant, u64)>,
}

impl Book {
    /// Keeps the report; returns `Some(left_out)` when a line is due now,
    /// with the reports of the same move the log left out since its last line.
    fn report(&mut self, machine: &str, from: &str, event: &str, now: Instant) -> Option<u64> {
        let same = |m: &Illegal| m.machine == machine && m.from == from && m.event == event;
        if let Some(m) = self.queue.iter_mut().find(|m| same(m)) {
            m.count += 1;
        } else if self.queue.len() < QUEUE_LIMIT {
            self.queue.push_back(Illegal {
                machine: machine.to_owned(),
                from: from.to_owned(),
                event: event.to_owned(),
                count: 1,
            });
        } else {
            self.lost += 1;
        }
        let key = (machine.to_owned(), from.to_owned(), event.to_owned());
        match self.logged.get_mut(&key) {
            Some((at, left_out)) if now.saturating_duration_since(*at) < LOG_GAP => {
                *left_out += 1;
                None
            }
            Some((at, left_out)) => {
                let n = *left_out;
                *at = now;
                *left_out = 0;
                Some(n)
            }
            None => {
                if self.logged.len() >= LOGGED_LIMIT {
                    self.logged.clear();
                }
                self.logged.insert(key, (now, 0));
                Some(0)
            }
        }
    }

    fn take(&mut self) -> Taken {
        Taken { moves: self.queue.drain(..).collect(), lost: std::mem::take(&mut self.lost) }
    }
}

static BOOK: Mutex<Option<Book>> = Mutex::new(None);
static SEQ: AtomicU64 = AtomicU64::new(0);

/// Reports a move `machine`'s table has no row for: the state `from` and
/// the event, which the machine left unapplied. Writes one WARN line on
/// [`TARGET`] (the same move at most once in ten minutes, the next line
/// counting the ones left out) and keeps the move for the driver's
/// [`take_illegal`]. Never panics and never blocks for long; call it from
/// any thread of any part of the validator.
pub fn illegal(machine: &str, from: &str, event: &str) {
    let due = {
        let mut book = BOOK.lock().unwrap_or_else(|e| e.into_inner());
        book.get_or_insert_with(Book::default).report(machine, from, event, Instant::now())
    };
    // Written after the lock is released, so a log layer that reports a
    // move of its own cannot wait on itself.
    match due {
        Some(0) => tracing::warn!(
            target: TARGET, machine, from, event,
            "illegal transition: {machine} has no row for {event} in {from}; the state is unchanged"
        ),
        Some(n) => tracing::warn!(
            target: TARGET, machine, from, event,
            "illegal transition: {machine} has no row for {event} in {from}; the state is unchanged \
             ({n} more since the last line)"
        ),
        None => {}
    }
}

/// The moves reported since the last call, and how many the full queue
/// lost. The node's driver calls it at each pass and raises
/// [`ILLEGAL_TRANSITION`] for them.
pub fn take_illegal() -> Taken {
    BOOK.lock().unwrap_or_else(|e| e.into_inner()).as_mut().map(Book::take).unwrap_or_default()
}

/// `v` as one line of JSON, its serde form. A value that does not
/// serialize gives its error's words in brackets, so a report is never lost
/// for want of a name.
pub fn json<T: Serialize + ?Sized>(v: &T) -> String {
    serde_json::to_string(v).unwrap_or_else(|e| format!("<not serializable: {e}>"))
}

fn value<T: Serialize + ?Sized>(v: &T) -> Value {
    serde_json::to_value(v).unwrap_or_else(|e| Value::String(format!("<not serializable: {e}>")))
}

/// One line of the transition log, in the encoding of `vectors/sm`, or none
/// when the step changed nothing and had no effect:
///
/// `{"sm":"join","v":1,"seq":118,"now":1000,"from":..,"event":..,"to":..,"fx":[..]}`
///
/// `from` is the whole state, so each line checks alone. A machine with
/// several copies (one per cycle, one per peer) names the copy in
/// `machine`, for example `cycle/20765`.
///
/// `v` is the version of the machine's encoding: raise it whenever the serde
/// form of its state, events or effects changes, so a checker refuses lines
/// it cannot read. A state never holds a secret: keys appear by key ID only,
/// because the whole state goes into the line.
#[allow(clippy::too_many_arguments)]
pub fn transition_line<S: Serialize, E: Serialize, F: Serialize>(
    machine: &str,
    v: u32,
    seq: u64,
    now: u64,
    from: &S,
    event: &E,
    to: &S,
    fx: &[F],
) -> Option<String> {
    let (from, to, fx) = (value(from), value(to), value(fx));
    if from == to && fx.as_array().is_some_and(|a| a.is_empty()) {
        return None;
    }
    Some(format!(
        r#"{{"sm":{},"v":{v},"seq":{seq},"now":{now},"from":{from},"event":{},"to":{to},"fx":{fx}}}"#,
        json(machine),
        json(event)
    ))
}

/// Writes the step's line of the transition log at DEBUG on [`TARGET`],
/// numbered in this process's one sequence; nothing when DEBUG is off for
/// the target, or when the step changed nothing and had no effect.
pub fn transition<S: Serialize, E: Serialize, F: Serialize>(
    machine: &str,
    v: u32,
    now: u64,
    from: &S,
    event: &E,
    to: &S,
    fx: &[F],
) {
    if !tracing::enabled!(target: TARGET, tracing::Level::DEBUG) {
        return;
    }
    let (f, t, x) = (value(from), value(to), value(fx));
    if f == t && x.as_array().is_some_and(|a| a.is_empty()) {
        return;
    }
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    if let Some(line) = transition_line(machine, v, seq, now, &f, event, &t, x.as_array().map_or(&[][..], |a| a)) {
        tracing::debug!(target: TARGET, "{line}");
    }
}

/// Writes a machine's configuration line, `{"sm":..,"v":..,"cfg":{..}}`, at
/// DEBUG on [`TARGET`]: at each process start before the machine's first
/// step, and again whenever its configuration changes. A checker reads it as
/// a boundary: the first state after it is the one restored from what was
/// saved, not the last line's `to`.
pub fn config_line<C: Serialize>(machine: &str, v: u32, cfg: &C) {
    if tracing::enabled!(target: TARGET, tracing::Level::DEBUG) {
        tracing::debug!(target: TARGET, r#"{{"sm":{},"v":{v},"cfg":{}}}"#, json(machine), json(cfg));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_move_is_queued_once_and_counted() {
        let mut b = Book::default();
        let t = Instant::now();
        assert_eq!(b.report("join", "Held", "WalkLost", t), Some(0));
        assert_eq!(b.report("join", "Held", "WalkLost", t), None);
        assert_eq!(b.report("join", "Off", "WalkLost", t), Some(0));
        let taken = b.take();
        assert_eq!(taken.lost, 0);
        assert_eq!(taken.moves.len(), 2);
        assert_eq!(taken.moves[0].count, 2);
        assert_eq!(taken.moves[0].to_string(), "join: no row for WalkLost in Held (2 times)");
        assert_eq!(taken.moves[1].to_string(), "join: no row for WalkLost in Off");
        assert_eq!(b.take(), Taken::default());
    }

    #[test]
    fn a_full_queue_counts_what_it_could_not_keep() {
        let mut b = Book::default();
        let t = Instant::now();
        for i in 0..QUEUE_LIMIT + 3 {
            b.report("peers", &format!("S{i}"), "E", t);
        }
        // A move already queued is still counted while the queue is full.
        b.report("peers", "S0", "E", t);
        let taken = b.take();
        assert_eq!(taken.moves.len(), QUEUE_LIMIT);
        assert_eq!(taken.lost, 3);
        assert_eq!(taken.moves[0].count, 2);
    }

    #[test]
    fn the_log_writes_a_move_once_per_gap_and_counts_the_rest() {
        let mut b = Book::default();
        let t = Instant::now();
        assert_eq!(b.report("eth-light", "Round", "Poll", t), Some(0));
        for _ in 0..5 {
            assert_eq!(b.report("eth-light", "Round", "Poll", t + Duration::from_secs(10)), None);
        }
        assert_eq!(b.report("eth-light", "Round", "Poll", t + LOG_GAP), Some(5));
        assert_eq!(b.report("eth-light", "Round", "Poll", t + LOG_GAP), None);
        // The queue keeps every report whatever the log does.
        assert_eq!(b.take().moves[0].count, 8);
    }

    #[test]
    fn the_logs_memory_is_bounded() {
        let mut b = Book::default();
        let t = Instant::now();
        for i in 0..LOGGED_LIMIT + 1 {
            b.report("display", &format!("S{i}"), "E", t);
        }
        assert!(b.logged.len() <= LOGGED_LIMIT);
        // Forgotten, so written again once.
        assert_eq!(b.report("display", "S0", "E", t), Some(0));
    }

    #[test]
    fn the_process_queue_hands_reports_to_the_driver() {
        // Other tests of this binary report moves too: look only at this one's machine.
        illegal("sm-test-process-queue", "A", "B");
        illegal("sm-test-process-queue", "A", "B");
        let mine: Vec<Illegal> =
            take_illegal().moves.into_iter().filter(|m| m.machine == "sm-test-process-queue").collect();
        assert_eq!(mine.len(), 1);
        assert_eq!(mine[0].count, 2);
    }

    #[derive(Serialize)]
    enum Phase {
        Seeking { next_at: u64 },
        Held,
    }

    #[derive(Serialize)]
    enum Ev {
        Pass,
    }

    #[derive(Serialize)]
    enum Fx {
        Log(String),
    }

    #[test]
    fn a_transition_line_is_the_lean_lanes_format() {
        let line = transition_line(
            "join",
            1,
            118,
            1000,
            &Phase::Seeking { next_at: 990 },
            &Ev::Pass,
            &Phase::Held,
            &[Fx::Log("held".into())],
        )
        .unwrap();
        assert_eq!(
            line,
            r#"{"sm":"join","v":1,"seq":118,"now":1000,"from":{"Seeking":{"next_at":990}},"event":"Pass","to":"Held","fx":[{"Log":"held"}]}"#
        );
        let back: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(back["to"], "Held");
    }

    #[test]
    fn a_step_that_changed_nothing_writes_no_line() {
        let none: [Fx; 0] = [];
        assert_eq!(transition_line("join", 1, 1, 5, &Phase::Held, &Ev::Pass, &Phase::Held, &none), None);
        // An effect alone is a line.
        assert!(
            transition_line("join", 1, 1, 5, &Phase::Held, &Ev::Pass, &Phase::Held, &[Fx::Log("x".into())]).is_some()
        );
    }

    #[test]
    fn json_never_fails() {
        assert_eq!(json(&Phase::Held), r#""Held""#);
        let mut m = std::collections::HashMap::new();
        m.insert(vec![1u8], 2u8); // a map with non-string keys does not serialize
        assert!(json(&m).starts_with("<not serializable: "));
    }
}
