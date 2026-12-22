//! A key stopped because it was seen signing on another machine is kept in
//! two places: the signer's stop file, which refuses its votes, and the
//! settings' entry, which says why and lets the holder resume it. A crash
//! between the two writes, or settings that could not be read, leaves one
//! without the other. At each start the node puts them back together:
//! [`reconcile`] says how, and it always keeps the key stopped.

use serde::{Deserialize, Serialize};

/// What to do for one key at a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    /// They agree.
    None,
    /// The signer stopped the key and the settings lost why: write the entry
    /// again, so the page and the CLI offer Resume, with the evidence
    /// [`node_api::status::ELSEWHERE_STOPPED`].
    Recreate {
        /// The cycle the stop file names.
        cycle_day: u32,
    },
    /// The settings say the key is stopped and the signer does not: stop it
    /// again. The holder resumes it as any stopped key.
    Restop {
        /// The cycle the entry names.
        cycle_day: u32,
    },
}

/// The action for a key whose stop file names `stop_file` (the cycle it
/// was stopped at) and whose settings entry names `entry` (the cycle seen).
pub fn reconcile(stop_file: Option<u32>, entry: Option<u32>) -> Action {
    match (stop_file, entry) {
        (None, None) | (Some(_), Some(_)) => Action::None,
        (Some(cycle_day), None) => Action::Recreate { cycle_day },
        (None, Some(cycle_day)) => Action::Restop { cycle_day },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_case_keeps_the_key_stopped() {
        assert_eq!(reconcile(None, None), Action::None);
        assert_eq!(reconcile(Some(5), Some(7)), Action::None);
        assert_eq!(reconcile(Some(5), None), Action::Recreate { cycle_day: 5 });
        assert_eq!(reconcile(None, Some(7)), Action::Restop { cycle_day: 7 });
        assert_eq!(
            serde_json::to_value(Action::Recreate { cycle_day: 5 }).unwrap(),
            serde_json::json!({"Recreate": {"cycle_day": 5}})
        );
    }
}
