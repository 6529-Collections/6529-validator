//! The blind rule (P53 §12 item 1, P38 §2.1 rules 1 and 2).
//!
//! A node reads 6529.io's values for cycle `N` only after every key on the
//! node has closed `N`: its vote is published, or the node recorded
//! NOT_SIGNED for it (P53 §2's state machine). The gate is a type: live data
//! for `N` is parsed only through
//! [`FetchedFile::open`](crate::fetch::FetchedFile::open) and the readers of
//! [`fetch`](crate::fetch) and [`api`](crate::api), and each of them needs a
//! [`BlindToken`] for `N`. The only ways to obtain a token are
//! [`BlindToken::issue`], which reads the caller's [`SignerStateView`], and
//! [`BlindToken::issue_observer`], which needs an [`ObserverConfig`] that
//! the operator turned on.
//!
//! The gate fails closed:
//!
//! - a view that lists no key does not open it (a key store that loads late
//!   or reads an empty file must not look like an observer);
//! - every use of a token reads the view again: the key set must be the one
//!   the token was issued for, and every key must still have closed the
//!   cycle ([`BlindError::KeySetChanged`]);
//! - an observer token stops working as soon as the view lists a key.
//!
//! # Current values
//!
//! Some live data carries no cycle of its own: the API's current values
//! (live TDH, the newest listing rows, today's totals and rules). Read on
//! day `D`, they are cycle `D`'s live values, whatever token reads them. So
//! [`BlindToken::check_current`] admits a read on day `D` only on the day
//! the token's cycle was signed in, and only once every key has closed
//! cycle `D` itself. For an on-time vote `D` is the token's own cycle. For a
//! cycle signed LATE in day `D`'s window (P53 §10.2) it is not: while some
//! key has not closed `D`, the read is refused with
//! [`BlindError::CurrentDayOpen`], and that cycle is compared without L4
//! ([`crate::report::L4Status::Unavailable`]). The refusal is the gate
//! working, not a leak.
//!
//! # What does not compile
//!
//! A token cannot be built any other way, an admitted upload cannot be
//! relabelled, a fetched file's provenance cannot be rewritten, and the
//! upload parsers are not public. `tests/compile_fail.rs` checks each case
//! against the compiler's exact error, on the pinned stable toolchain
//! (`tests/ui/*.rs` and their `.stderr` files).
//!
//! The view is the caller's, so the gate is as good as the signer state it
//! reads (P53 §5.6 keeps that state on disk, flushed before a signature
//! leaves the process).

use std::fmt;

/// A validator key's identifier, `keyId` of P53 §5.1.
pub type KeyId = [u8; 32];

/// What the signer state records for one key and one cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyCycleState {
    /// Neither a published vote nor a NOT_SIGNED record: the cycle is still
    /// open for this key, so the node must stay blind.
    Open,
    /// The key's vote for the cycle has been published, in the cycle's own
    /// window.
    Voted,
    /// The key's vote was published in the window of the later day
    /// `window_day`, with the LATE flag (P53 §10.2).
    VotedLate { window_day: u32 },
    /// The node recorded NOT_SIGNED for this key and cycle, with a P53
    /// §13.2 reason code.
    NotSigned { reason: String },
}

/// Read access to the node's signer state, supplied by the caller.
pub trait SignerStateView {
    /// Every validator key on this node. An error means the signer state is
    /// missing or unreadable, and the gate stays shut.
    fn node_keys(&self) -> Result<Vec<KeyId>, String>;

    /// The state of `key` for cycle `cycle_day`.
    fn key_state(&self, key: &KeyId, cycle_day: u32) -> Result<KeyCycleState, String>;
}

/// The explicit observer mode: a node that holds no validator key and
/// compares anyway (an analysis node, a manual run). It is off by default
/// and is turned on in the node's configuration, never inferred from an
/// empty key list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ObserverConfig {
    pub enabled: bool,
}

/// Why the gate refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlindError {
    /// The signer state could not be read.
    SignerState(String),
    /// The view lists no key: the gate fails closed. A node without keys
    /// uses [`BlindToken::issue_observer`].
    NoKeys,
    /// Observer mode was asked for but is not turned on.
    ObserverNotConfigured,
    /// Observer mode was asked for by a node whose view lists keys.
    ObserverWithKeys(usize),
    /// A key has not closed the cycle yet.
    StillOpen { key: KeyId, cycle_day: u32 },
    /// The node lists one key twice: its signer state is not trustworthy.
    DuplicateKey(KeyId),
    /// The node's key set is no longer the one the token was issued for.
    KeySetChanged { cycle_day: u32 },
    /// Live data for one cycle offered with a token for another.
    CycleMismatch { token: u32, data: u32 },
    /// The live data is not what the slot expects (for example a wallet
    /// upload where the consolidated upload belongs, or two uploads with
    /// different blocks).
    WrongData(String),
    /// Data that carries no cycle of its own (the API's current values) is
    /// data of the day it is read; a token reads it only on the day its
    /// cycle was signed in.
    StaleToken { token: u32, current: u32 },
    /// The current values of day `current` are cycle `current`'s live
    /// values, and `key` has not closed that cycle yet: the token of the
    /// earlier cycle `token`, signed LATE in this day's window, does not
    /// read them, and cycle `token` is compared without L4.
    CurrentDayOpen { token: u32, current: u32, key: KeyId },
}

impl fmt::Display for BlindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BlindError::SignerState(e) => write!(f, "signer state unreadable, comparison stays blind: {}", e),
            BlindError::NoKeys => {
                write!(f, "the signer state lists no key: comparison stays blind (observer mode is configured, not inferred)")
            }
            BlindError::ObserverNotConfigured => write!(f, "observer mode is not turned on"),
            BlindError::ObserverWithKeys(n) => write!(f, "observer mode refused: the signer state lists {} key(s)", n),
            BlindError::StillOpen { key, cycle_day } => write!(
                f,
                "key 0x{} has neither voted nor recorded NOT_SIGNED for cycle {}: comparison stays blind",
                tdh_core::types::hex(key),
                cycle_day
            ),
            BlindError::DuplicateKey(key) => write!(f, "signer state lists key 0x{} twice", tdh_core::types::hex(key)),
            BlindError::KeySetChanged { cycle_day } => {
                write!(f, "the node's keys changed after the token for cycle {} was issued", cycle_day)
            }
            BlindError::CycleMismatch { token, data } => {
                write!(f, "live data for cycle {} offered with a token for cycle {}", data, token)
            }
            BlindError::WrongData(e) => write!(f, "live data refused: {}", e),
            BlindError::StaleToken { token, current } => write!(
                f,
                "a token for cycle {} cannot read the current data of day {} (it reads on the day its cycle was signed in)",
                token, current
            ),
            BlindError::CurrentDayOpen { token, current, key } => write!(
                f,
                "L4 unavailable for cycle {}: the current values of day {} are cycle {}'s, which key 0x{} has not closed yet",
                token,
                current,
                current,
                tdh_core::types::hex(key)
            ),
        }
    }
}

impl std::error::Error for BlindError {}

/// Proof, for one cycle, that every key on the node had closed it, bound to
/// the key set it was issued for and checked against the view again on
/// every use. Not `Clone`, not constructible outside this module.
pub struct BlindToken<'v> {
    cycle_day: u32,
    /// The day whose window the cycle was signed in: the cycle itself, or
    /// the later day of a LATE signature (P53 §10.2).
    signed_in_day: u32,
    /// The key set at issue, ascending.
    keys: Vec<KeyId>,
    view: &'v dyn SignerStateView,
    observer: bool,
}

impl fmt::Debug for BlindToken<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlindToken")
            .field("cycle_day", &self.cycle_day)
            .field("signed_in_day", &self.signed_in_day)
            .field("keys", &self.keys.len())
            .field("observer", &self.observer)
            .finish()
    }
}

/// The node's keys, ascending, refusing duplicates.
fn key_set(view: &dyn SignerStateView) -> Result<Vec<KeyId>, BlindError> {
    let keys = view.node_keys().map_err(BlindError::SignerState)?;
    let mut set = std::collections::BTreeSet::new();
    for key in &keys {
        if !set.insert(*key) {
            return Err(BlindError::DuplicateKey(*key));
        }
    }
    Ok(set.into_iter().collect())
}

/// Every key closed `cycle_day`; returns the latest window a key signed it
/// in (the cycle itself when on time or not signed).
fn closed(view: &dyn SignerStateView, keys: &[KeyId], cycle_day: u32) -> Result<u32, BlindError> {
    let mut signed_in = cycle_day;
    for key in keys {
        match view.key_state(key, cycle_day).map_err(BlindError::SignerState)? {
            KeyCycleState::Voted | KeyCycleState::NotSigned { .. } => {}
            KeyCycleState::VotedLate { window_day } => {
                if window_day <= cycle_day {
                    return Err(BlindError::SignerState(format!(
                        "a LATE vote for cycle {} in the window of day {}",
                        cycle_day, window_day
                    )));
                }
                signed_in = signed_in.max(window_day);
            }
            KeyCycleState::Open => return Err(BlindError::StillOpen { key: *key, cycle_day }),
        }
    }
    Ok(signed_in)
}

impl<'v> BlindToken<'v> {
    /// Issue a token for `cycle_day` if, and only if, the view lists at
    /// least one key, no key twice, and each of them is
    /// [`KeyCycleState::Voted`], [`KeyCycleState::VotedLate`] or
    /// [`KeyCycleState::NotSigned`] for that cycle. An empty key list is
    /// refused ([`BlindError::NoKeys`]).
    pub fn issue(view: &'v dyn SignerStateView, cycle_day: u32) -> Result<BlindToken<'v>, BlindError> {
        let keys = key_set(view)?;
        if keys.is_empty() {
            return Err(BlindError::NoKeys);
        }
        let signed_in_day = closed(view, &keys, cycle_day)?;
        Ok(BlindToken { cycle_day, signed_in_day, keys, view, observer: false })
    }

    /// Issue an observer token: only with observer mode turned on, and only
    /// while the view lists no key. The token keeps checking that.
    pub fn issue_observer(
        view: &'v dyn SignerStateView,
        config: &ObserverConfig,
        cycle_day: u32,
    ) -> Result<BlindToken<'v>, BlindError> {
        if !config.enabled {
            return Err(BlindError::ObserverNotConfigured);
        }
        let keys = key_set(view)?;
        if !keys.is_empty() {
            return Err(BlindError::ObserverWithKeys(keys.len()));
        }
        Ok(BlindToken { cycle_day, signed_in_day: cycle_day, keys, view, observer: true })
    }

    /// The cycle this token opens.
    pub fn cycle_day(&self) -> u32 {
        self.cycle_day
    }

    /// The day whose window the cycle was signed in (P53 §10.2): the cycle
    /// day, or a later day for a LATE signature.
    pub fn signed_in_day(&self) -> u32 {
        self.signed_in_day
    }

    /// How many keys the token was issued for (0 for an observer).
    pub fn keys_checked(&self) -> usize {
        self.keys.len()
    }

    pub fn is_observer(&self) -> bool {
        self.observer
    }

    /// The gate again: the view's key set must still be the token's, and
    /// every key must still have closed the cycle.
    pub fn recheck(&self) -> Result<(), BlindError> {
        let now = key_set(self.view)?;
        if now != self.keys {
            return Err(BlindError::KeySetChanged { cycle_day: self.cycle_day });
        }
        if !self.observer {
            closed(self.view, &self.keys, self.cycle_day)?;
        }
        Ok(())
    }

    /// Admit data of `data_cycle_day`: the gate holds and the cycles match.
    pub fn check(&self, data_cycle_day: u32) -> Result<(), BlindError> {
        self.recheck()?;
        if data_cycle_day == self.cycle_day {
            Ok(())
        } else {
            Err(BlindError::CycleMismatch { token: self.cycle_day, data: data_cycle_day })
        }
    }

    /// Admit data that has no cycle of its own and is read on `current_day`
    /// (the API's current values, which are cycle `current_day`'s live
    /// values): only on the day the token's cycle was signed in (a later
    /// day for a LATE signature, P53 §10.2), and only once every key has
    /// closed cycle `current_day` as well ([`BlindError::CurrentDayOpen`]).
    pub fn check_current(&self, current_day: u32) -> Result<(), BlindError> {
        self.recheck()?;
        if current_day != self.signed_in_day {
            return Err(BlindError::StaleToken { token: self.cycle_day, current: current_day });
        }
        match closed(self.view, &self.keys, current_day) {
            Ok(_) => Ok(()),
            Err(BlindError::StillOpen { key, .. }) => {
                Err(BlindError::CurrentDayOpen { token: self.cycle_day, current: current_day, key })
            }
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// A signer state held in memory, for tests.
    #[derive(Default)]
    pub struct MemoryView {
        pub keys: RefCell<Vec<KeyId>>,
        pub states: RefCell<BTreeMap<(KeyId, u32), KeyCycleState>>,
        pub broken: bool,
    }

    impl SignerStateView for MemoryView {
        fn node_keys(&self) -> Result<Vec<KeyId>, String> {
            if self.broken {
                return Err("signer state file missing".into());
            }
            Ok(self.keys.borrow().clone())
        }

        fn key_state(&self, key: &KeyId, cycle_day: u32) -> Result<KeyCycleState, String> {
            Ok(self.states.borrow().get(&(*key, cycle_day)).cloned().unwrap_or(KeyCycleState::Open))
        }
    }

    /// Two keys: one voted for `cycle_day`, the other recorded NOT_SIGNED.
    pub fn closed_view(cycle_day: u32) -> MemoryView {
        let v = MemoryView { keys: RefCell::new(vec![[1u8; 32], [2u8; 32]]), ..Default::default() };
        v.close(cycle_day);
        v
    }

    impl MemoryView {
        pub fn close(&self, cycle_day: u32) {
            let mut s = self.states.borrow_mut();
            s.insert(([1u8; 32], cycle_day), KeyCycleState::Voted);
            s.insert(([2u8; 32], cycle_day), KeyCycleState::NotSigned { reason: "DUAL_RUN_MISMATCH".into() });
        }
    }

    #[test]
    fn issues_when_every_key_closed_the_cycle() {
        let v = closed_view(20_740);
        let t = BlindToken::issue(&v, 20_740).unwrap();
        assert_eq!((t.cycle_day(), t.signed_in_day(), t.keys_checked()), (20_740, 20_740, 2));
        assert!(t.check(20_740).is_ok());
        assert_eq!(t.check(20_739), Err(BlindError::CycleMismatch { token: 20_740, data: 20_739 }));
        assert!(!format!("{:?}", t).contains("view"));
    }

    #[test]
    fn refuses_while_any_key_is_open() {
        let v = closed_view(20_740);
        v.states.borrow_mut().remove(&([2u8; 32], 20_740));
        assert_eq!(
            BlindToken::issue(&v, 20_740).unwrap_err(),
            BlindError::StillOpen { key: [2u8; 32], cycle_day: 20_740 }
        );
        // A vote for an earlier cycle does not open a later one.
        let v = closed_view(20_739);
        assert!(matches!(BlindToken::issue(&v, 20_740), Err(BlindError::StillOpen { .. })));
    }

    #[test]
    fn refuses_without_signer_state() {
        let v = MemoryView { broken: true, ..Default::default() };
        assert!(matches!(BlindToken::issue(&v, 1), Err(BlindError::SignerState(_))));
        let on = ObserverConfig { enabled: true };
        assert!(matches!(BlindToken::issue_observer(&v, &on, 1), Err(BlindError::SignerState(_))));
    }

    #[test]
    fn refuses_a_duplicated_key() {
        let v = closed_view(5);
        v.keys.borrow_mut().push([1u8; 32]);
        assert_eq!(BlindToken::issue(&v, 5).unwrap_err(), BlindError::DuplicateKey([1u8; 32]));
    }

    /// Review probe `empty_key_list_fails_open`: a view with no key opened
    /// the gate for any cycle, today's and next year's included. It fails
    /// closed now.
    #[test]
    fn an_empty_key_list_fails_closed() {
        let v = MemoryView::default();
        for day in [9, 20_741, 20_741 + 365] {
            assert_eq!(BlindToken::issue(&v, day).unwrap_err(), BlindError::NoKeys);
        }
    }

    #[test]
    fn observer_mode_is_configured_not_inferred() {
        let v = MemoryView::default();
        assert_eq!(
            BlindToken::issue_observer(&v, &ObserverConfig::default(), 9).unwrap_err(),
            BlindError::ObserverNotConfigured
        );
        let on = ObserverConfig { enabled: true };
        let t = BlindToken::issue_observer(&v, &on, 9).unwrap();
        assert!(t.is_observer() && t.check(9).is_ok() && t.check_current(9).is_ok());
        // A node with keys is not an observer.
        let keyed = closed_view(9);
        assert_eq!(BlindToken::issue_observer(&keyed, &on, 9).unwrap_err(), BlindError::ObserverWithKeys(2));
        // A key that appears later stops the observer token.
        v.keys.borrow_mut().push([3u8; 32]);
        assert_eq!(t.check(9), Err(BlindError::KeySetChanged { cycle_day: 9 }));
    }

    /// Review finding: a token was never checked again after a key was
    /// added. A changed key set now shuts an issued token.
    #[test]
    fn a_changed_key_set_shuts_an_issued_token() {
        let v = closed_view(20_740);
        let t = BlindToken::issue(&v, 20_740).unwrap();
        v.keys.borrow_mut().push([4u8; 32]);
        assert_eq!(t.check(20_740), Err(BlindError::KeySetChanged { cycle_day: 20_740 }));
        assert_eq!(t.check_current(20_740), Err(BlindError::KeySetChanged { cycle_day: 20_740 }));
        // Removing a key changes the set too.
        v.keys.borrow_mut().retain(|k| *k == [1u8; 32]);
        assert_eq!(t.check(20_740), Err(BlindError::KeySetChanged { cycle_day: 20_740 }));
        // The same set again (in another order), still closed: open.
        *v.keys.borrow_mut() = vec![[2u8; 32], [1u8; 32]];
        assert!(t.check(20_740).is_ok());
        // A state that no longer shows the cycle closed shuts it.
        v.states.borrow_mut().insert(([2u8; 32], 20_740), KeyCycleState::Open);
        assert!(matches!(t.check(20_740), Err(BlindError::StillOpen { .. })));
    }

    #[test]
    fn late_signatures_read_in_their_window() {
        let v = closed_view(20_740);
        v.states.borrow_mut().insert(([1u8; 32], 20_740), KeyCycleState::VotedLate { window_day: 20_742 });
        let t = BlindToken::issue(&v, 20_740).unwrap();
        assert_eq!(t.signed_in_day(), 20_742);
        // Day 20,742's current values are cycle 20,742's: not before every
        // key closed it.
        assert_eq!(
            t.check_current(20_742),
            Err(BlindError::CurrentDayOpen { token: 20_740, current: 20_742, key: [1u8; 32] })
        );
        v.close(20_742);
        assert!(t.check_current(20_742).is_ok());
        assert_eq!(t.check_current(20_741), Err(BlindError::StaleToken { token: 20_740, current: 20_741 }));
        assert_eq!(t.check_current(20_740), Err(BlindError::StaleToken { token: 20_740, current: 20_740 }));
        // Every key must have closed the current day, not only one.
        v.states.borrow_mut().insert(([2u8; 32], 20_742), KeyCycleState::Open);
        assert_eq!(
            t.check_current(20_742),
            Err(BlindError::CurrentDayOpen { token: 20_740, current: 20_742, key: [2u8; 32] })
        );
        assert!(t.check_current(20_742).unwrap_err().to_string().starts_with("L4 unavailable for cycle 20740"));
        // An on-time token's day is its own cycle, closed at issue.
        let on_time = closed_view(20_741);
        assert!(BlindToken::issue(&on_time, 20_741).unwrap().check_current(20_741).is_ok());
        // A LATE vote cannot be in the cycle's own or an earlier window.
        v.states.borrow_mut().insert(([1u8; 32], 20_740), KeyCycleState::VotedLate { window_day: 20_740 });
        assert!(matches!(BlindToken::issue(&v, 20_740), Err(BlindError::SignerState(_))));
    }
}
