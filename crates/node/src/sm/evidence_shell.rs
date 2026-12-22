//! The shell of the evidence machine ([`crate::sm::evidence`]): the only
//! code that changes `Core::evidence_sm` and the settings' lists beside it
//! (`pending_evidence`, `pending_evidence_unknown`).

use crate::core::Core;
use crate::sm::evidence::{self, Drop, Effect, Event};

/// Steps the machine and copies the list into the settings. `true` when
/// the list must be written at once (a piece was received: before it is
/// stored).
fn apply(core: &mut Core, e: Event) -> bool {
    let now = core.now;
    let from = std::mem::take(&mut core.evidence_sm);
    let (to, fx) = evidence::step(from.clone(), e.clone(), now);
    node_api::sm::transition(evidence::MACHINE, 1, now, &from, &e, &to, &fx);
    core.evidence_sm = to;
    let (known, unknown) = evidence::persist(&core.evidence_sm);
    if core.settings.pending_evidence != known || core.settings.pending_evidence_unknown != unknown {
        core.settings.pending_evidence = known;
        core.settings.pending_evidence_unknown = unknown;
        core.dirty.settings = true;
    }
    let mut now_write = false;
    for f in fx {
        match f {
            Effect::Persist => now_write = true,
            Effect::Illegal { from, event } => {
                node_api::sm::illegal(evidence::MACHINE, &node_api::sm::json(&from), &node_api::sm::json(&event));
            }
        }
    }
    now_write
}

/// A new piece went into the pool. `today` is the cycle now on a trusted
/// clock, else `None`. Whether the settings must be written before the
/// piece is stored.
pub(crate) fn received(core: &mut Core, key: String, named: u32, today: Option<u32>) -> bool {
    apply(core, Event::Received { key, named, today })
}

/// The clock is trusted: pieces that came while it wasn't arrive today.
pub(crate) fn trusted(core: &mut Core, today: u32) {
    if core.evidence_sm.pieces.values().any(|p| p.arrival.is_none()) {
        apply(core, Event::Trusted { today });
    }
}

/// The book recorded the piece, or already held it.
pub(crate) fn attributed(core: &mut Core, key: String) {
    apply(core, Event::Attributed { key });
}

/// The piece leaves unrecorded.
pub(crate) fn dropped(core: &mut Core, key: String, why: Drop) {
    apply(core, Event::Dropped { key, why });
}

/// The daily prune: pieces naming a cycle before `floor` leave.
pub(crate) fn pruned(core: &mut Core, floor: u32) {
    let old: Vec<String> =
        core.evidence_sm.pieces.iter().filter(|(_, p)| p.named < floor).map(|(k, _)| k.clone()).collect();
    if old.is_empty() {
        return;
    }
    for k in &old {
        tracing::info!(
            "evidence: the double vote {} was never recorded and is too old to be; set aside",
            crate::sm::evidence::piece_words(k)
        );
    }
    apply(core, Event::Pruned { floor });
}
