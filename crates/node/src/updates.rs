//! The release check's alerts (`docs/releases-feed.md`, "What a validator
//! does with it"; ARCHITECTURE.md §2.10).
//!
//! `validator run` hands the node a release check
//! ([`node_api::ports::Updates`]); each pass the driver reads its view and
//! keeps these alerts in step with it. Their codes, levels and words are
//! node-api's ([`node_api::updates`]), which node-ui's fake node says too.
//!
//! When an alert's words change (another version, another deadline) it is
//! raised afresh, so an acknowledged notice of 0.1.1 does not hide 0.1.2. A
//! check that failed (unreachable, a bad signature, an older list) raises
//! nothing: the view's `error` says it quietly. The node installs nothing,
//! ever (P36).

use crate::core::Core;
use node_api::status::UpdateView;

pub use node_api::updates::{
    date_words, day_words, desired, CODES, DEADLINE_WARN_SECS, PAUSE_WHERE, UNSAFE_RELEASE, UPDATE_AVAILABLE,
    UPDATE_DEADLINE, UPDATE_URGENT,
};

/// What a release listed unsafe does besides the warning.
///
/// **OWNER DECISION PENDING (2026-11-01).** The owner is choosing between:
/// never pause signing; a holder's opt-in setting, off by default; or pause
/// signing automatically. Until then the node only warns
/// ([`UNSAFE_RELEASE`], AL1, and the red banner) and keeps signing. The
/// decision is added as a variant here and handled in the one marked branch
/// of [`apply`]; nothing else reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsafeAction {
    /// Warn only.
    Warn,
}

/// This release's choice: [`UnsafeAction::Warn`].
pub const UNSAFE_ACTION: UnsafeAction = UnsafeAction::Warn;

/// Keeps the update alerts in step with `v` (called by the driver each
/// pass).
pub fn apply(core: &mut Core, v: &UpdateView, horizon: Option<u64>) {
    let now = core.now;
    let want = desired(v, horizon, now);
    if v.unsafe_reason.is_some() {
        match UNSAFE_ACTION {
            // OWNER DECISION PENDING: the warning above is all 0.1 does.
            // Pausing (by the holder's opt-in, or automatically) is added
            // here, as a new UnsafeAction, when the owner decides.
            UnsafeAction::Warn => {}
        }
    }
    for code in CODES {
        match want.iter().find(|w| w.1 == code) {
            Some((level, _, message)) => {
                // New words or a new level (another version, another day, a
                // release now listed): raised afresh, unacknowledged.
                let same = core.alerts.message_of(code).is_some_and(|m| m == message)
                    && core.alerts.level_of(code).is_none_or(|l| l == *level);
                if core.alerts.message_of(code).is_some() && !same {
                    core.clear_alert(code);
                }
                core.alert(*level, code, None, message.clone());
            }
            None => core.clear_alert(code),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 0.1 only warns: the owner's decision is pending.
    #[test]
    fn an_unsafe_release_only_warns() {
        assert_eq!(UNSAFE_ACTION, UnsafeAction::Warn);
    }
}
