//! The shell of the exclusion timeline's machine ([`crate::sm::timeline`]):
//! the only code that changes `Core::timeline` and the settings'
//! `timeline_owed` beside it.

use crate::core::Core;
use crate::sm::timeline::{self, Effect, Event, Gates, State};

/// Steps the machine; returns whether a walk is to start.
fn apply(core: &mut Core, e: Event) -> bool {
    let now = core.now;
    let from = core.timeline.clone();
    let (to, fx) = timeline::step(from.clone(), e.clone(), now);
    node_api::sm::transition(timeline::MACHINE, 1, now, &from, &e, &to, &fx);
    core.timeline = to;
    let mut walk = false;
    for f in fx {
        match f {
            Effect::Walk => walk = true,
            Effect::Persist => {
                core.settings.timeline_owed = core.timeline.owed;
                core.dirty.settings = true;
            }
            Effect::Forgiven => tracing::info!(
                "history: the exclusion timeline is no longer asked of peers: this validator's own exclusion \
                 book holds faults it recorded, and keeps them"
            ),
            Effect::Illegal { from, event } => {
                node_api::sm::illegal(timeline::MACHINE, &node_api::sm::json(&from), &node_api::sm::json(&event));
            }
        }
    }
    walk
}

/// A join took its lease from peers, or reproduces the agreed cycle: the
/// timeline is owed, across restarts. Called more than once is the same.
pub(crate) fn joined(core: &mut Core) {
    apply(core, Event::Joined);
}

/// The saved exclusion book could not be read at the start.
pub(crate) fn book_lost(core: &mut Core) {
    apply(core, Event::BookLost);
}

/// A pass: whether a walk is to start now.
pub(crate) fn check(core: &mut Core, gates: Gates) -> bool {
    apply(core, Event::Check(gates))
}

/// The walk came back: `Some(any_final)`, or `None` when it could not run.
pub(crate) fn walked(core: &mut Core, served: Option<bool>) {
    let e = match served {
        Some(any_final) => Event::Served { any_final },
        None => Event::Failed,
    };
    apply(core, e);
}

/// The state at a start, from the settings.
pub(crate) fn restore(owed: bool) -> State {
    timeline::restore(owed)
}

/// Whether the timeline is owed: the lease came from peers in a join.
pub(crate) fn owed(core: &Core) -> bool {
    core.timeline.owed
}
