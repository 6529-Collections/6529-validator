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

use crate::core::{Core, DAY};
use node_api::status::UpdateView;
use node_api::NetworkKind;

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

/// Warn the operator once per UTC day of this run, even with release checks
/// off, from 14 days before `horizon`, the Ethereum fork horizon in force
/// (`node::eth_horizon`: the chain's rule, else this release's date). The
/// separate 48-hour update prompt still needs a safe listed release.
pub(crate) fn operator_notice(
    network: NetworkKind,
    horizon: u64,
    now: u64,
    last_day: &mut Option<u64>,
) -> Option<String> {
    if network != NetworkKind::Mainnet || now >= horizon || horizon - now > 14 * DAY {
        return None;
    }
    let day = now / DAY;
    if last_day.is_some_and(|last| day <= last) {
        return None;
    }
    *last_day = Some(day);
    Some(format!(
        "This validator stops reading Ethereum on {} UTC. Check for a supported Validator update before then.",
        node_api::updates::horizon_words(horizon)
    ))
}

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

    #[test]
    fn the_daily_notice_gives_the_time_for_a_midday_cutoff() {
        let at = 1_800_974_423;
        let mut last = None;
        let first = at - 14 * DAY;
        let notice = |now, last: &mut Option<u64>| operator_notice(NetworkKind::Mainnet, at, now, last);
        assert_eq!(notice(first - 1, &mut last), None);
        let line = notice(first, &mut last).unwrap();
        assert!(line.contains("Tue 26 Jan 2027 at 14:40:23 UTC."), "{line}");
        assert_eq!(notice(first + 1, &mut last), None);
        assert_eq!(notice(at - 1, &mut last), Some(line));
        assert_eq!(notice(at, &mut None), None);
    }

    #[test]
    fn operator_notice_starts_fourteen_days_before_the_configured_horizon() {
        // A rule's horizon, 30 days before this release's date.
        let at = node_api::UPDATE_BY_UNIX - 30 * DAY;
        let first = at - 14 * DAY;
        let mut last = None;
        let notice = |now, last: &mut Option<u64>| operator_notice(NetworkKind::Mainnet, at, now, last);
        assert_eq!(operator_notice(NetworkKind::Devnet, at, first, &mut last), None);
        assert_eq!(notice(first - 1, &mut last), None);
        assert_eq!(last, None);
        let line = notice(first, &mut last).unwrap();
        assert!(line.contains(&day_words(at)));
        assert_eq!(notice(first, &mut last), None);
        assert_eq!(notice(first + DAY, &mut last), Some(line.clone()));
        // A clock correction must not repeat a warning already printed.
        assert_eq!(notice(first, &mut last), None);
        assert_eq!(notice(at - 1, &mut None), Some(line));
        assert_eq!(notice(at, &mut None), None);
        assert_eq!(notice(u64::MAX, &mut None), None);
        // The notice follows the horizon it is given, not this release's date.
        assert_eq!(operator_notice(NetworkKind::Mainnet, node_api::UPDATE_BY_UNIX, first, &mut None), None);
    }

    /// 0.1 only warns: the owner's decision is pending.
    #[test]
    fn an_unsafe_release_only_warns() {
        assert_eq!(UNSAFE_ACTION, UnsafeAction::Warn);
    }
}
