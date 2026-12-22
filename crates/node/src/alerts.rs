//! The shell of the alerts machine (`node_api::sm::alerts`): it runs one
//! step on the node's book, writes the step's log lines, reports an
//! illegal move, and says whether the book must be saved and the status
//! refreshed. `Core::alert` and its siblings call it; so does the node's
//! start, before there is a `Core`.

use crate::books::Alerts;
use crate::core::CycleMem;
use node_api::sm::alerts::{self as machine, Cfg, DayStage, Effect, Event};
use node_api::types::{AlertLevel, CycleState};
use std::collections::BTreeMap;

/// What a step asks of the node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// Save the book.
    pub persist: bool,
    /// The status changed.
    pub changed: bool,
}

/// The node's settings for the machine.
pub const CFG: Cfg = Cfg { cap: machine::ALERTS_KEPT, stale_grace: machine::STALE_GRACE, quiet: machine::QUIET };

/// The one alert an event is about, when it is about one.
fn id_of_event(e: &Event) -> Option<String> {
    match e {
        Event::Raise { code, day, .. } | Event::Clear { code, day } | Event::Succeeded { code, day, .. } => {
            Some(machine::id_of(code, *day))
        }
        Event::Acknowledge { id } => Some(id.clone()),
        Event::Days { .. } | Event::Start { .. } => None,
    }
}

/// One step of `book` at `now` (protocol seconds), its effects performed.
///
/// The transition log (`node_api::sm`, at DEBUG) gets one line for each
/// alert that changed, as `alerts/<id>`: for an event about one alert, that
/// alert's line (an alert a raise pushed out of a full book shows as its
/// cleared line in the log); for a day's pass or a start, every change.
pub fn run(book: &mut Alerts, e: Event, now: u64) -> Outcome {
    let logged = tracing::enabled!(target: node_api::sm::TARGET, tracing::Level::DEBUG);
    let one = id_of_event(&e);
    let is_days = matches!(e, Event::Days { .. });
    // A start's line names the counts, not the whole saved book, once per
    // alert that changed.
    let summary = |e: &Event| match e {
        Event::Start { reloaded, notes } => {
            serde_json::json!({"Start": {"reloaded": reloaded.by_id.len(), "notes": notes.len()}})
        }
        e => serde_json::to_value(e).unwrap_or_default(),
    };
    let before = match (&one, logged) {
        (_, false) => None,
        (Some(id), true) => Some(Alerts {
            by_id: book.by_id.get(id).map(|a| (id.clone(), a.clone())).into_iter().collect(),
            started_unix: book.started_unix,
        }),
        // A day's pass can only end what is about a day, stale or quiet.
        (None, true) if is_days => Some(Alerts {
            by_id: book
                .by_id
                .iter()
                .filter(|(_, a)| a.cycle_day.is_some() || !a.shown())
                .map(|(k, a)| (k.clone(), a.clone()))
                .collect(),
            started_unix: book.started_unix,
        }),
        (None, true) => Some(book.clone()),
    };
    let event = logged.then(|| summary(&e));
    let (after, fx) = machine::step(&CFG, std::mem::take(book), e, now);
    *book = after;
    if let (Some(before), Some(event)) = (before, event) {
        let changes = match &one {
            Some(id) => {
                let (b, a) = (before.by_id.get(id).cloned(), book.by_id.get(id).cloned());
                if b == a {
                    vec![]
                } else {
                    vec![(id.clone(), b, a)]
                }
            }
            // A day's pass only ends or changes what it was given.
            None if is_days => {
                machine::changes(&before, book).into_iter().filter(|(id, _, _)| before.by_id.contains_key(id)).collect()
            }
            None => machine::changes(&before, book),
        };
        for (id, from, to) in changes {
            // Each line carries its own alert's log lines, not the step's.
            // "alert AL2 <id>: ..." or "alert AL2 <id> cleared".
            let about =
                |line: &str| line.split(' ').nth(2).is_some_and(|w| w == id || w.strip_suffix(':') == Some(&id));
            let own: Vec<&Effect> = fx
                .iter()
                .filter(|f| match f {
                    Effect::Log { line, .. } | Effect::Cleared { line, .. } => about(line),
                    _ => false,
                })
                .collect();
            let name = format!("{}/{id}", machine::MACHINE);
            node_api::sm::transition(&name, machine::VERSION, now, &from, &event, &to, &own);
        }
    }
    let mut out = Outcome::default();
    for f in fx {
        match f {
            Effect::Log { level, line } => match level {
                AlertLevel::AL1 => tracing::error!("{line}"),
                AlertLevel::AL2 | AlertLevel::AL3 => tracing::warn!("{line}"),
                // A note (a new validator waits for its history by design) is
                // not an alert to watch for (round 6's operator).
                AlertLevel::AL4 => tracing::debug!("{line}"),
            },
            Effect::Cleared { level: AlertLevel::AL4, line } => tracing::debug!("{line}"),
            Effect::Cleared { line, .. } => tracing::info!("{line}"),
            Effect::Persist => out.persist = true,
            Effect::Changed => out.changed = true,
            Effect::Illegal { from, event } => node_api::sm::illegal(machine::MACHINE, &from, &event),
        }
    }
    out
}

/// How far `day` has gone, for the alerts about it.
pub fn stage(c: Option<&CycleMem>, now: u64) -> DayStage {
    let Some(c) = c else { return DayStage::Gone };
    match c.record.state {
        CycleState::Open | CycleState::Closed | CycleState::Computing => DayStage::Waiting,
        CycleState::Certified => DayStage::Past,
        CycleState::Frozen => DayStage::Gone,
        CycleState::Signed | CycleState::NotSigned if c.window.signing_open(now) => DayStage::Signing,
        CycleState::Signed | CycleState::NotSigned => DayStage::Live,
    }
}

/// The stage of each day an alert in `book` is about.
pub fn stages(book: &Alerts, cycles: &BTreeMap<u32, CycleMem>, now: u64) -> BTreeMap<u32, DayStage> {
    book.by_id.values().filter_map(|a| a.cycle_day).map(|d| (d, stage(cycles.get(&d), now))).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each cycle state, with the signing window open and closed, gives
    /// the stage the alerts about its day end by.
    #[test]
    fn a_days_stage_follows_its_cycle() {
        assert_eq!(stage(None, 0), DayStage::Gone, "a day no longer held");
        let mut c = CycleMem::new_closed(20_000, 0);
        let (open, after) = (c.window.opens, c.window.closes + 1);
        let cases = [
            (CycleState::Open, open, DayStage::Waiting),
            (CycleState::Closed, after, DayStage::Waiting),
            (CycleState::Computing, after, DayStage::Waiting),
            (CycleState::Signed, open, DayStage::Signing),
            (CycleState::NotSigned, open, DayStage::Signing),
            (CycleState::Signed, after, DayStage::Live),
            (CycleState::NotSigned, after, DayStage::Live),
            (CycleState::Certified, open, DayStage::Past),
            (CycleState::Frozen, after, DayStage::Gone),
        ];
        for (state, now, want) in cases {
            c.record.state = state;
            assert_eq!(stage(Some(&c), now), want, "{state:?} at {now}");
        }
    }
}
