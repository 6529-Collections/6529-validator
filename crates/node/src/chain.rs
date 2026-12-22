//! What a node without its history has checked of the network's recent
//! days, forward from a history checkpoint (B93; ARCHITECTURE.md §2.9's
//! chain): per day, the FINAL STRONG certificate the checkpoint's roster
//! endorsed, the Roster object it was made on (which key each bit is), and
//! the keys that signed it; and where the keys' daily reports say their
//! computers run. Every day is weighed with the checkpoint's roster, never
//! with the day's own Roster object, whose weights no signature covers
//! (AGREE-01, rc.8).
//!
//! The checkpoint chain job fills it as soon as peers connect, apart from
//! the history download; the local API reads it
//! (`NetworkView::newest_agreed`, `KeysView::account_keys`). A node that
//! holds its history reads its own records instead.

use node_api::status::PlaceView;
use node_api::B32;
use protocol::messages::{Certificate, CycleReport, Roster};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// One day checked through the chain.
#[derive(Clone, Debug)]
pub struct ChainDay {
    /// The FINAL certificate the checkpoint's roster endorsed, STRONG on
    /// its own roster.
    pub cert: Certificate,
    /// The Roster object it verifies against: which key each of its bits
    /// is. Its weights are the certificate's own word and count for nothing
    /// here.
    pub roster: Arc<Roster>,
    /// The keyIds whose signatures it holds.
    pub signers: BTreeSet<B32>,
}

/// [`crate::core::Core::chain`].
#[derive(Clone, Debug, Default)]
pub struct ChainSeen {
    /// The checkpoint the chain started from, once a day was checked.
    pub checkpoint_day: Option<u32>,
    /// That checkpoint's roster: every day is checked against it and
    /// weighed with it.
    pub checkpoint_roster: Option<Arc<Roster>>,
    /// The days checked, by cycle (the last few only).
    pub days: BTreeMap<u32, ChainDay>,
    /// Per keyId, the newest daily report's place, from reports whose
    /// signature verified against a held grant.
    pub places: BTreeMap<B32, PlaceView>,
}

impl ChainSeen {
    /// The newest day checked.
    pub fn newest(&self) -> Option<(&u32, &ChainDay)> {
        self.days.iter().next_back()
    }

    /// Takes in what one run of the chain found: its days, the last
    /// [`DAYS_KEPT`] kept, and each key's newer place. A run from another
    /// checkpoint than the one held replaces the days held, which were
    /// weighed with that one's roster. Returns the newest day the run
    /// added, when it is newer than every day held before.
    pub fn take(&mut self, found: ChainFound) -> Option<u32> {
        let before = self.days.keys().next_back().copied();
        if let (Some(c), false) = (found.checkpoint_day, found.days.is_empty()) {
            if self.checkpoint_day != Some(c) {
                self.days.clear();
            }
            self.checkpoint_day = Some(c);
            self.checkpoint_roster = found.checkpoint_roster.clone();
        }
        let added = found.days.last().map(|(d, _)| *d).filter(|d| before.is_none_or(|b| *d > b));
        self.days.extend(found.days);
        while self.days.len() > DAYS_KEPT {
            self.days.pop_first();
        }
        for (k, p) in found.places {
            if self.places.get(&k).is_none_or(|held| held.cycle_day <= p.cycle_day) {
                self.places.insert(k, p);
            }
        }
        added
    }
}

/// Days [`ChainSeen::days`] keeps, the newest.
pub const DAYS_KEPT: usize = 8;

/// The waits after runs of the chain that failed in a row, in real seconds
/// (a devnet's clock runs faster, the wait does not): the last repeats.
pub const RETRY_REAL_SECS: [u64; 5] = [2, 4, 8, 15, 30];

/// The wait after `failures` runs of the chain failed in a row, real
/// seconds ([`RETRY_REAL_SECS`]).
pub fn retry_real_secs(failures: u32) -> u64 {
    let i = (failures.max(1) - 1) as usize;
    RETRY_REAL_SECS[i.min(RETRY_REAL_SECS.len() - 1)]
}

/// What one run of the chain found (`crate::node::Job::Chain`).
#[derive(Clone, Debug, Default)]
pub struct ChainFound {
    /// The checkpoint the run started from; `None` when it went on from the
    /// newest day checked before.
    pub checkpoint_day: Option<u32>,
    /// The roster of the checkpoint it checked every day against.
    pub checkpoint_roster: Option<Arc<Roster>>,
    /// The days it checked, oldest first: of the days it walked, the last
    /// [`DAYS_KEPT`].
    pub days: Vec<(u32, ChainDay)>,
    /// Per keyId, the newest place a report of the days kept names, from a
    /// report whose signature verifies against a grant the walk holds.
    pub places: BTreeMap<B32, PlaceView>,
    /// The newest day a peer served a FINAL certificate of that states it
    /// is STRONG, endorsed or not.
    pub newest_final: Option<u32>,
    /// The day the chain reached: the last day endorsed, or the day the run
    /// started from.
    pub reached: Option<u32>,
    /// No peer answered for a day the run walked.
    pub unanswered: bool,
}

impl ChainFound {
    /// Whether the run left something to try again soon: a day no peer
    /// answered for, or a FINAL certificate served of a day after the one
    /// the chain reached.
    pub fn short(&self) -> bool {
        self.unanswered || self.newest_final.is_some_and(|f| self.reached.is_none_or(|r| f > r))
    }
}

/// Where a computer runs, as its report declares it (P53 §7.5 tier 1,
/// D159): its continent, kind of place and country as reports name them.
pub fn place_of(r: &CycleReport) -> PlaceView {
    place_of_body(r.cycle_day, &r.body)
}

/// [`place_of`] of a report's body, of cycle `day`.
pub fn place_of_body(day: u32, b: &protocol::messages::CycleReportBody) -> PlaceView {
    PlaceView {
        cycle_day: day,
        infrastructure: b.infrastructure.map(|k| format!("{k:?}")),
        continent: b.continent.map(|k| format!("{k:?}")),
        country: b.location_country().ok().flatten().map(|c| c.as_str().to_string()),
    }
}

/// When the chain runs ([`crate::core::Core::chain_runs`]).
#[derive(Clone, Debug, Default)]
pub struct ChainRuns {
    /// A run is under way.
    pub running: bool,
    /// When the last run began, protocol seconds; `None` before the first.
    pub last_at: Option<u64>,
    /// The fewest peers connected since the last run began.
    pub peers: usize,
    /// Runs that failed in a row.
    pub failures: u32,
    /// When a run that failed is tried again, protocol seconds.
    pub retry_at: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn day(d: u32) -> (u32, ChainDay) {
        let header = node_api::types::CycleHeader {
            cycle_day: d,
            boundary: protocol::messages::boundary(d),
            tdh_rule_id: [0; 32],
            cutoff_number: 0,
            cutoff_hash: [0; 32],
            cutoff_timestamp: 0,
            wallet_root: [0; 32],
            wallet_count: 0,
            identity_count: 0,
            total_tdh: 0,
            token_root: [0; 32],
            token_count: 0,
        };
        let cert = Certificate {
            cycle_day: d,
            header,
            weight_basis: [0; 32],
            roster_root: [0; 32],
            roster_count: 0,
            w: 0,
            groups: vec![],
            signed_weight: 0,
            raw_signed_tdh: 0,
            raw_registered_tdh: 0,
            network_tdh: 0,
            signing_accounts: 0,
            flags: 0,
            excluded_accounts: vec![],
        };
        let roster = Arc::new(Roster { cycle_day: d, weight_basis: [0; 32], entries: vec![] });
        (d, ChainDay { cert, roster, signers: BTreeSet::new() })
    }

    fn place(d: u32, continent: &str) -> PlaceView {
        PlaceView { cycle_day: d, continent: Some(continent.into()), ..PlaceView::default() }
    }

    /// The last eight days, the checkpoint once a day was checked from it,
    /// and each key's newest place; the newest day a run adds is said once.
    #[test]
    fn the_chain_keeps_its_newest_days_and_places() {
        let mut seen = ChainSeen::default();
        let nothing = ChainFound { checkpoint_day: Some(100), ..ChainFound::default() };
        assert_eq!(seen.take(nothing), None);
        assert_eq!(seen.checkpoint_day, None, "no day checked from it yet");
        let first = ChainFound {
            checkpoint_day: Some(100),
            days: (100..=110).map(day).collect(),
            places: [([1; 32], place(109, "Europe"))].into(),
            ..ChainFound::default()
        };
        assert_eq!(seen.take(first), Some(110));
        assert_eq!(seen.checkpoint_day, Some(100));
        assert_eq!(seen.days.keys().copied().collect::<Vec<_>>(), (103..=110).collect::<Vec<_>>());
        // A run that went on from day 110: no checkpoint of its own.
        let next = ChainFound {
            days: vec![day(111)],
            places: [([1; 32], place(108, "Asia")), ([2; 32], place(111, "Oceania"))].into(),
            ..ChainFound::default()
        };
        assert_eq!(seen.take(next), Some(111));
        assert_eq!(seen.checkpoint_day, Some(100));
        assert_eq!(seen.newest().map(|(d, _)| *d), Some(111));
        assert_eq!(seen.places[&[1; 32]].continent.as_deref(), Some("Europe"), "the newer report's place stays");
        assert_eq!(seen.places[&[2; 32]].cycle_day, 111);
        // The same day again adds nothing new.
        assert_eq!(seen.take(ChainFound { days: vec![day(111)], ..ChainFound::default() }), None);
    }

    /// AGREE-01: the days held are weighed with their checkpoint's roster,
    /// so a run from a newer checkpoint replaces them, and its roster with
    /// them; a run that went on from the days held keeps both.
    #[test]
    fn a_run_from_another_checkpoint_replaces_the_days_held() {
        let roster = |d: u32| Some(Arc::new(Roster { cycle_day: d, weight_basis: [d as u8; 32], entries: vec![] }));
        let mut seen = ChainSeen::default();
        let first = ChainFound {
            checkpoint_day: Some(100),
            checkpoint_roster: roster(100),
            days: (100..=103).map(day).collect(),
            ..ChainFound::default()
        };
        assert_eq!(seen.take(first), Some(103));
        assert_eq!(seen.checkpoint_roster, roster(100));
        let on = ChainFound { checkpoint_roster: roster(100), days: vec![day(104)], ..ChainFound::default() };
        assert_eq!(seen.take(on), Some(104));
        assert_eq!((seen.checkpoint_day, seen.days.len()), (Some(100), 5));
        let newer = ChainFound {
            checkpoint_day: Some(102),
            checkpoint_roster: roster(102),
            days: (102..=104).map(day).collect(),
            ..ChainFound::default()
        };
        assert_eq!(seen.take(newer), None, "no day newer than those held before");
        assert_eq!(seen.checkpoint_day, Some(102));
        assert_eq!(seen.checkpoint_roster, roster(102));
        assert_eq!(seen.days.keys().copied().collect::<Vec<_>>(), vec![102, 103, 104]);
    }

    /// B93: a run that failed is tried again within seconds, never minutes.
    #[test]
    fn a_run_that_failed_is_tried_again_within_seconds() {
        let waits: Vec<u64> = (1..=7).map(retry_real_secs).collect();
        assert_eq!(waits, vec![2, 4, 8, 15, 30, 30, 30]);
        assert_eq!(retry_real_secs(0), 2);
        let found = |reached| ChainFound { newest_final: Some(12), reached, ..ChainFound::default() };
        assert!(found(Some(11)).short(), "a FINAL certificate past the chain's end");
        assert!(!found(Some(12)).short());
        assert!(found(None).short());
        assert!(ChainFound { unanswered: true, reached: Some(12), ..ChainFound::default() }.short());
        assert!(!ChainFound { reached: Some(12), ..ChainFound::default() }.short(), "nothing final served");
    }
}
