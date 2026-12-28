//! The blind gate's view of this node's signer state (P53 §12 item 1,
//! ARCHITECTURE.md §2.8): the legacy comparator may read external values for
//! cycle N only once every key on this node closed N, its vote published
//! or its NOT_SIGNED settled. `compare::BlindToken::issue` reads this view,
//! and reads it again on every use.

use crate::core::CycleMem;
use crate::node::Shared;
use compare::{KeyCycleState, KeyId, SignerStateView};
use node_api::status::Outcome;
use std::sync::Arc;

/// [`SignerStateView`] over the node's cycle records and keys.
pub struct View {
    pub(crate) shared: Arc<Shared>,
}

impl std::fmt::Debug for View {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("compare::View")
    }
}

/// A key's state in a cycle, from its record and the cycle's state (pure,
/// for tests), by [`CycleMem::key_closed`]: a vote published or fixed by
/// the window's end, or the day settled (it says why, or its window ended:
/// [`CycleMem::window_ended`], never the clock alone). A key with no outcome, or still pending, when
/// the day settled is the day's reason or a closed window, never the
/// signer's refusal of a second vote.
pub fn key_state(c: &CycleMem, key: &KeyId, _now: u64) -> KeyCycleState {
    let closed = || node_api::types::WINDOW_CLOSED.to_string();
    match c.outcome(key) {
        // Signed: its vote is fixed, open only until it is sent or the
        // window ends (a vote not sent by then never will be).
        Some(o) if o.outcome == Outcome::Signed => match (c.key_closed(key), c.window.is_late()) {
            (false, _) => KeyCycleState::Open,
            (true, true) => KeyCycleState::VotedLate { window_day: c.window.window_day },
            (true, false) => KeyCycleState::Voted,
        },
        _ if !c.key_closed(key) => KeyCycleState::Open,
        Some(o) if o.outcome == Outcome::NotSigned => {
            KeyCycleState::NotSigned { reason: o.reason.clone().unwrap_or_else(closed) }
        }
        // A key the cycle doesn't authorize can't sign it.
        _ if !c.authorizes(key) => KeyCycleState::NotSigned {
            reason: node_api::types::reason_code(protocol::messages::NotSignedReason::NotGranted).into(),
        },
        _ => KeyCycleState::NotSigned { reason: c.record.not_signed.clone().unwrap_or_else(closed) },
    }
}

/// The gate's view of a key in a cycle ([`key_state`]), with one rule more:
/// a cycle that can still sign and whose comparison hasn't gone out is
/// open, whatever its keys did. Its own comparison latches it before it
/// reads anything (`compare_due`), so it never waits on this. Another
/// cycle's read of this cycle's live values (the API's current values, read
/// for a LATE cycle signed in this one's window, `BlindToken::check_current`)
/// waits until this cycle is latched or can no longer sign. A key that comes
/// to this node later, or is authorized later, could otherwise sign a day
/// whose live values this node had read (the fourth review of the
/// comparison rules).
pub fn view_state(c: &CycleMem, key: &KeyId, now: u64) -> KeyCycleState {
    // The latch as saved: one set in memory whose write failed doesn't open
    // the day's values to another cycle (the day's own job waits for the
    // write too).
    let latched = c.saved_state.as_ref().is_some_and(|s| s.compare_sent);
    if !latched && c.record.not_signed.is_none() && !c.window_ended() {
        return KeyCycleState::Open;
    }
    key_state(c, key, now)
}

impl SignerStateView for View {
    fn node_keys(&self) -> Result<Vec<KeyId>, String> {
        // From the signer itself: a key store that reads empty must not
        // look like an observer (the gate refuses an empty list). A key the
        // holder retired never signs again, so the gate doesn't ask about
        // it, as the node's own key list leaves it out.
        let keys = self.shared.signer.keys().map_err(|e| e.to_string())?;
        let retired = self.shared.lock().settings.retired.clone();
        keys.iter()
            .filter(|k| !retired.contains(&k.key_id.to_lowercase()))
            .map(|k| node_api::hex::parse32(&k.key_id))
            .collect()
    }

    fn key_state(&self, key: &KeyId, cycle_day: u32) -> Result<KeyCycleState, String> {
        let core = self.shared.lock();
        let now = core.now;
        if let Some(c) = core.cycles.get(&cycle_day) {
            return Ok(view_state(c, key, now));
        }
        drop(core);
        match self.shared.store.cycle_with_state(cycle_day) {
            Ok(Some((r, state))) => Ok(view_state(&CycleMem::from_stored(r, state), key, now)),
            Ok(None) => Ok(KeyCycleState::Open),
            Err(e) => Err(e.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A cycle that can still sign holds its live values open until its
    /// comparison went out, whatever its keys did: another cycle's read of
    /// them waits. Once latched, or once it can't sign, the keys' own states
    /// answer.
    #[test]
    fn a_signable_cycle_holds_its_live_values_until_it_is_latched() {
        let day = 20_740;
        let mut c = CycleMem::new_closed(day, 0);
        c.resolved = Some(std::sync::Arc::new(protocol::grants::Resolved::default()));
        let (unlisted, voted) = ([7; 32], [8; 32]);
        let open = c.window.opens + 60;
        c.outcome_mut(&voted).outcome = Outcome::Signed;
        c.outcome_mut(&voted).published_unix = Some(open);
        assert!(c.key_closed(&unlisted), "the day's own comparison doesn't wait for it");
        assert_eq!(view_state(&c, &unlisted, open), KeyCycleState::Open, "another cycle's read waits");
        assert_eq!(view_state(&c, &voted, open), KeyCycleState::Open, "a published vote too, while the day signs");
        c.sm.compare_sent = true;
        assert_eq!(view_state(&c, &voted, open), KeyCycleState::Open, "latched in memory, not saved yet");
        c.saved_state = Some(node_api::sm::cycle::persist(&c.sm));
        assert_eq!(view_state(&c, &unlisted, open), KeyCycleState::NotSigned { reason: "NOT_GRANTED".into() });
        assert_eq!(view_state(&c, &voted, open), KeyCycleState::Voted);
        // A day that can't sign, never compared: its keys answer.
        let mut d = CycleMem::new_closed(day, 0);
        d.resolved = Some(std::sync::Arc::new(protocol::grants::Resolved::default()));
        d.record.not_signed = Some("DUAL_RUN_MISMATCH".into());
        assert_eq!(view_state(&d, &unlisted, open), KeyCycleState::NotSigned { reason: "NOT_GRANTED".into() });
    }

    #[test]
    fn a_key_closes_a_cycle_by_a_published_vote_or_a_settled_no_vote() {
        let day = 20_740;
        let mut c = CycleMem::new_closed(day, 0);
        let k = [7; 32];
        let open = c.window.opens + 60;
        assert_eq!(key_state(&c, &k, open), KeyCycleState::Open);
        c.outcome_mut(&k).outcome = Outcome::Signed;
        assert_eq!(key_state(&c, &k, open), KeyCycleState::Open, "signed, not published yet");
        c.outcome_mut(&k).published_unix = Some(open);
        assert_eq!(key_state(&c, &k, open), KeyCycleState::Voted);
        let k2 = [8; 32];
        c.outcome_mut(&k2).outcome = Outcome::NotSigned;
        c.outcome_mut(&k2).reason = Some("NOT_GRANTED".into());
        assert_eq!(key_state(&c, &k2, open), KeyCycleState::Open, "a grant may still arrive");
        // The clock alone settles nothing: the window ends on a trusted one.
        assert_eq!(key_state(&c, &k2, c.window.closes + 1), KeyCycleState::Open);
        let k3 = [6; 32];
        c.outcome_mut(&k3).outcome = Outcome::Signed;
        assert_eq!(key_state(&c, &k3, c.window.closes + 1), KeyCycleState::Open, "signed, not sent yet");
        c.sm.window_over = true;
        assert_eq!(key_state(&c, &k2, c.window.closes + 1), KeyCycleState::NotSigned { reason: "NOT_GRANTED".into() });
        // A vote never sent by the window's end never will be: closed.
        assert_eq!(key_state(&c, &k3, c.window.closes + 1), KeyCycleState::Voted);
        assert!(!c.keys_open(&[k3], c.window.closes + 1));
        c.record.not_signed = Some("DUAL_RUN_MISMATCH".into());
        assert!(matches!(key_state(&c, &k2, open), KeyCycleState::NotSigned { .. }));
        let late = protocol::window::Window::for_cycle(day, c.window.opens + 20 * 3600);
        c.window = late;
        assert_eq!(key_state(&c, &k, open), KeyCycleState::VotedLate { window_day: day + 1 });
    }

    /// Only a trusted clock settles a key: a tick a day past the close on a
    /// clock that can't be trusted leaves it open; a trusted one closes it.
    #[test]
    fn only_a_trusted_clock_settles_a_pending_key() {
        use crate::sm::shell::{self, Reading};
        let mut c = CycleMem::new_closed(20_740, 0);
        let opens = c.window.opens;
        let input = node_api::sm::cycle::Event::Input { finalized_unix: opens + 60, next_timestamp: opens + 12 };
        assert!(shell::apply(&mut c, input, opens + 100, Reading { trusted: true, day: Some(opens + 100) }));
        let k = [7; 32];
        c.outcome_mut(&k).outcome = Outcome::Pending;
        let late = c.window.closes + 86_400;
        shell::tick(&mut c, Reading { trusted: false, day: Some(late) });
        assert_eq!(key_state(&c, &k, late), KeyCycleState::Open);
        assert!(c.keys_open(&[k], late));
        shell::tick(&mut c, Reading { trusted: true, day: Some(late) });
        assert_eq!(key_state(&c, &k, late), KeyCycleState::NotSigned { reason: "WINDOW_CLOSED".into() });
        assert!(!c.keys_open(&[k], late));
    }

    /// A key with no outcome when the window closed is a closed window,
    /// never SIGNER_STATE (the signer's refusal of a second vote).
    #[test]
    fn a_closed_window_without_an_outcome_is_window_closed() {
        let mut c = CycleMem::new_closed(20_740, 0);
        c.sm.window_over = true;
        let k = [9; 32];
        let after = c.window.closes + 1;
        assert_eq!(key_state(&c, &k, after), KeyCycleState::NotSigned { reason: "WINDOW_CLOSED".into() });
        c.outcome_mut(&k).outcome = Outcome::NotSigned;
        assert_eq!(key_state(&c, &k, after), KeyCycleState::NotSigned { reason: "WINDOW_CLOSED".into() });
    }
}
