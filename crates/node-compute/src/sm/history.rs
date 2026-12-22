//! The history the data source holds, worked out from what its store holds
//! each time it is read: never kept beside the store, so it can't drift
//! from it, and a restart reads it as it was.
//!
//! [`crate::source::EthSource`] keeps the facts ([`StoreFacts`]) in memory,
//! writes them whenever the store changes (it opens, a scan commits, an
//! agreement is imported, confirmed or dropped), and answers
//! `DataSource::history_state` with [`derive`].

use node_api::config::HistoryChoice;
use node_api::ports::HistoryState;
use node_api::types::HistoryKind;
use serde::{Deserialize, Serialize};

/// What the store holds, for [`derive`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreFacts {
    /// The store's last committed block.
    pub through: Option<u64>,
    /// The store holds a confirmed agreement (the network mode).
    pub confirmed: bool,
    /// The cycle of an agreement imported and not yet reproduced.
    pub pending_day: Option<u32>,
    /// A full or unchecked scan reached a finalized block once
    /// (`eth/store/history-held.json`).
    pub full_done: bool,
    /// The count of a full or unchecked scan under way: blocks done and
    /// blocks to do.
    pub checking: Option<(u64, u64)>,
}

/// The history held, from the store's facts.
///
/// - The network mode: no block yet, or blocks with neither a confirmed
///   agreement nor a pending one (an import cut short between its two
///   writes), wait for the network's agreement; a confirmed agreement is a
///   held history; a pending one, an imported history whose root is not
///   reproduced yet. A scan's count never shows as a check here.
/// - The full and unchecked modes: held once a scan reached a finalized
///   block; else a check under way, with its count; else nothing yet.
pub fn derive(mode: HistoryChoice, f: &StoreFacts) -> HistoryState {
    match mode {
        HistoryChoice::Network => match (f.through, f.confirmed, f.pending_day) {
            (None, _, _) | (Some(_), false, None) => HistoryState::AwaitingAgreement,
            (Some(through), true, _) => HistoryState::Held { kind: HistoryKind::NetworkAgreed, through },
            (Some(_), false, Some(day)) => HistoryState::Imported { day },
        },
        HistoryChoice::Full | HistoryChoice::Unchecked => {
            let kind = if mode == HistoryChoice::Full { HistoryKind::FullCheck } else { HistoryKind::Unchecked };
            match (f.full_done, f.through, f.checking) {
                (true, Some(through), _) => HistoryState::Held { kind, through },
                (_, _, Some((done, total))) => HistoryState::Checking { done, total },
                _ => HistoryState::Empty,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(through: Option<u64>, confirmed: bool, pending_day: Option<u32>) -> StoreFacts {
        StoreFacts { through, confirmed, pending_day, ..StoreFacts::default() }
    }

    #[test]
    fn the_network_mode_holds_only_a_confirmed_agreement() {
        let n = HistoryChoice::Network;
        assert_eq!(derive(n, &facts(None, false, None)), HistoryState::AwaitingAgreement);
        assert_eq!(derive(n, &facts(None, false, Some(20_400))), HistoryState::AwaitingAgreement);
        assert_eq!(derive(n, &facts(Some(9), false, None)), HistoryState::AwaitingAgreement, "an import cut short");
        assert_eq!(derive(n, &facts(Some(9), false, Some(20_400))), HistoryState::Imported { day: 20_400 });
        let held = HistoryState::Held { kind: HistoryKind::NetworkAgreed, through: 9 };
        assert_eq!(derive(n, &facts(Some(9), true, None)), held);
        assert_eq!(derive(n, &facts(Some(9), true, Some(20_400))), held, "a confirmed agreement wins");
        let counting = StoreFacts { checking: Some((5, 10)), ..facts(Some(9), false, Some(20_400)) };
        assert_eq!(derive(n, &counting), HistoryState::Imported { day: 20_400 }, "a count is not a check here");
    }

    /// A restarted full-check node says its history at once, not "none"
    /// until its first poll.
    #[test]
    fn the_full_check_is_held_once_a_scan_reached_finality() {
        for (mode, kind) in
            [(HistoryChoice::Full, HistoryKind::FullCheck), (HistoryChoice::Unchecked, HistoryKind::Unchecked)]
        {
            assert_eq!(derive(mode, &StoreFacts::default()), HistoryState::Empty);
            let checking = StoreFacts { through: Some(9), checking: Some((9, 100)), ..StoreFacts::default() };
            assert_eq!(derive(mode, &checking), HistoryState::Checking { done: 9, total: 100 });
            let cut_short = StoreFacts { through: Some(9), ..StoreFacts::default() };
            assert_eq!(derive(mode, &cut_short), HistoryState::Empty, "a first check cut short, before its scan");
            let held =
                StoreFacts { through: Some(99), full_done: true, checking: Some((9, 100)), ..StoreFacts::default() };
            assert_eq!(derive(mode, &held), HistoryState::Held { kind, through: 99 });
        }
    }
}
