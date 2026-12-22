//! Peer scoring (P53 section 8.4).
//!
//! A peer that relays an invalid object loses gossipsub score through P4
//! ("invalid message deliveries") and through an application score from the
//! share of its messages that were rejected. A rejection gossipsub can no
//! longer score (the message had left its cache, or was a later copy that
//! the host validated afresh) is a late reject: the application score
//! charges it as P4 would, so repeated rejects reach the graylist however
//! late they are judged. A peer that floods messages the host ignores (over
//! its rate, past the validation deadline, or judged Ignore) loses
//! application score once its decaying ignore load passes a threshold.
//! Below the graylist threshold the host blocks it. Scores rest on peer IDs
//! and message validity only: the IP colocation factor (P6) is off, because
//! peers behind Tor share exit and onion addresses (section 8.1); clearnet
//! peers on one public address share one gossip budget instead
//! ([`crate::limits::budget_key`]).
//!
//! Mesh delivery scores (P3, P3b) are off as well. v1's topics are quiet,
//! votes come once a day, so a delivery quota would penalize honest peers.

use std::time::Duration;

use libp2p::gossipsub::{PeerScoreParams, PeerScoreThresholds, TopicScoreParams};

use crate::provisional::{
    SCORE_APP_MIN_SAMPLE, SCORE_APP_REJECT_SHARE_WEIGHT, SCORE_BEHAVIOUR_PENALTY_DECAY,
    SCORE_BEHAVIOUR_PENALTY_THRESHOLD, SCORE_BEHAVIOUR_PENALTY_WEIGHT, SCORE_GOSSIP_THRESHOLD,
    SCORE_GRAYLIST_THRESHOLD, SCORE_IGNORE_FLOOD_WEIGHT, SCORE_INVALID_MESSAGE_DECAY, SCORE_INVALID_MESSAGE_WEIGHT,
    SCORE_LATE_REJECT_WEIGHT, SCORE_PUBLISH_THRESHOLD, SCORE_RETAIN_TIME, SCORE_TOPIC_CAP,
};
use crate::topics::{Topic, Topics};
use crate::validation::Validation;

/// Score parameters for one topic.
pub fn topic_params() -> TopicScoreParams {
    TopicScoreParams {
        topic_weight: 1.0,
        // P1: time in mesh, up to SCORE_TOPIC_CAP after an hour.
        time_in_mesh_weight: SCORE_TOPIC_CAP / 3600.0,
        time_in_mesh_quantum: Duration::from_secs(1),
        time_in_mesh_cap: 3600.0,
        // P2: first deliveries of valid messages.
        first_message_deliveries_weight: 1.0,
        first_message_deliveries_decay: 0.999,
        first_message_deliveries_cap: SCORE_TOPIC_CAP,
        // P3 and P3b off: quiet topics.
        mesh_message_deliveries_weight: 0.0,
        mesh_message_deliveries_decay: 0.5,
        mesh_message_deliveries_cap: 1.0,
        mesh_message_deliveries_threshold: 1.0,
        mesh_message_deliveries_window: Duration::from_millis(10),
        mesh_message_deliveries_activation: Duration::from_secs(3600),
        mesh_failure_penalty_weight: 0.0,
        mesh_failure_penalty_decay: 0.5,
        // P4: rejected messages.
        invalid_message_deliveries_weight: SCORE_INVALID_MESSAGE_WEIGHT,
        invalid_message_deliveries_decay: SCORE_INVALID_MESSAGE_DECAY,
    }
}

/// Score parameters for the host's seven topics.
pub fn score_params(topics: &Topics) -> PeerScoreParams {
    PeerScoreParams {
        topics: Topic::ALL.iter().map(|t| (topics.hash(*t), topic_params())).collect(),
        topic_score_cap: SCORE_TOPIC_CAP,
        app_specific_weight: 1.0,
        // P6 off: Tor peers share addresses.
        ip_colocation_factor_weight: 0.0,
        // P7: broken IWANT promises. The host may drop an IWANT answer under
        // its global limits, so a few cost nothing.
        behaviour_penalty_weight: SCORE_BEHAVIOUR_PENALTY_WEIGHT,
        behaviour_penalty_threshold: SCORE_BEHAVIOUR_PENALTY_THRESHOLD,
        behaviour_penalty_decay: SCORE_BEHAVIOUR_PENALTY_DECAY,
        retain_score: SCORE_RETAIN_TIME,
        ..PeerScoreParams::default()
    }
}

/// The score thresholds.
pub fn score_thresholds() -> PeerScoreThresholds {
    PeerScoreThresholds {
        gossip_threshold: SCORE_GOSSIP_THRESHOLD,
        publish_threshold: SCORE_PUBLISH_THRESHOLD,
        graylist_threshold: SCORE_GRAYLIST_THRESHOLD,
        accept_px_threshold: 10.0,
        opportunistic_graft_threshold: 5.0,
    }
}

/// What the host's validation made of one peer's relayed messages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerStats {
    /// Messages accepted.
    pub accepted: u64,
    /// Messages ignored.
    pub ignored: u64,
    /// Messages rejected.
    pub rejected: u64,
    /// Sync requests dropped for exceeding the per-peer limits, or because
    /// the application's request queue was full.
    pub requests_refused: u64,
    /// Sync requests admitted and not yet answered or refused.
    pub requests_in_flight: u64,
    /// Messages ignored unvalidated: over the peer's message rate, its fair
    /// share of the global budgets or the global budgets themselves, or too
    /// many of its messages already waiting for validation; and control
    /// actions over its control budget or naming a topic of no other
    /// network. They count towards its ignore load.
    pub rate_limited: u64,
    /// Messages ignored unvalidated because this host was saturated (its
    /// validation queue or the application's message queue full). Not the
    /// peer's fault: no penalty.
    pub dropped: u64,
    /// Copies of messages already accepted, sent after gossipsub had
    /// forgotten them: ignored, and counted towards the peer's ignore load.
    pub replayed: u64,
    /// Messages ignored unvalidated because they waited for a validation
    /// worker past the deadline. They count towards the peer's ignore load.
    pub expired: u64,
    /// Rejects gossipsub could not score (P4): judged after the message left
    /// its cache, or on a copy validated afresh. Charged by the application
    /// score instead.
    pub late_rejected: u64,
    /// Accepts gossipsub could not forward, for the same reasons: delivered,
    /// and forwarded once gossipsub has forgotten the ID.
    pub late_accepted: u64,
    /// Sync answers to this peer refused for its answer budget or the
    /// host's.
    pub answers_refused: u64,
    /// Chain messages to this peer not sent (chain statistics only): its
    /// send queue was full (a peer that does not read), a forward's time in
    /// the queue was up, or the peer sent an IDONTWANT for a copy waiting
    /// for the send budget.
    pub unsent: u64,
    /// On a rack, this peer's IWANT replies refused at a block's reply cap
    /// (chain statistics only; `chain/budget.rs`): it asked for a block
    /// strangers had taken the cap of. Never counted in `unsent`, which
    /// says a peer is slow.
    pub replies_refused: u64,
    /// Sync requests to this peer over Tor that timed out, ended unanswered
    /// or were refused, each backing its protocol off for
    /// [`crate::provisional::SYNC_BACKOFF`] (not counted toward a broken
    /// peer).
    pub request_backoffs: u64,
}

impl PeerStats {
    /// Count one validation verdict.
    pub fn record(&mut self, v: Validation) {
        match v {
            Validation::Accept => self.accepted += 1,
            Validation::Ignore => self.ignored += 1,
            Validation::Reject => self.rejected += 1,
        }
    }

    /// Messages judged.
    pub fn total(&self) -> u64 {
        self.accepted + self.ignored + self.rejected
    }

    /// The application score (gossipsub P5): the rejected share of the
    /// peer's messages, over at least [`SCORE_APP_MIN_SAMPLE`] messages,
    /// times [`SCORE_APP_REJECT_SHARE_WEIGHT`]. Zero for a peer with no
    /// rejected message.
    pub fn app_score(&self) -> f64 {
        if self.rejected == 0 {
            return 0.0;
        }
        let denominator = self.total().max(SCORE_APP_MIN_SAMPLE);
        SCORE_APP_REJECT_SHARE_WEIGHT * (self.rejected as f64) / (denominator as f64)
    }
}

/// The late-reject part of the application score: P4's weight times the
/// square of the decayed count.
pub fn late_reject_score(late_rejects: f64) -> f64 {
    SCORE_LATE_REJECT_WEIGHT * late_rejects * late_rejects
}

/// The ignore-flood part of the application score: zero up to `threshold`,
/// then [`SCORE_IGNORE_FLOOD_WEIGHT`] times the square of the ignore load
/// over it.
pub fn ignore_flood_score(ignore_load: f64, threshold: f64) -> f64 {
    let excess = (ignore_load - threshold).max(0.0);
    SCORE_IGNORE_FLOOD_WEIGHT * excess * excess
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provisional;

    #[test]
    fn params_validate() {
        let topics = Topics::new(&provisional::network_id());
        score_params(&topics).validate().unwrap();
        score_thresholds().validate().unwrap();
        topic_params().validate().unwrap();
    }

    #[test]
    fn app_score_is_the_rejected_share() {
        let mut s = PeerStats::default();
        assert_eq!(s.app_score(), 0.0);
        s.record(Validation::Reject);
        // One rejected message counts over the minimum sample of ten.
        assert_eq!(s.app_score(), SCORE_APP_REJECT_SHARE_WEIGHT / 10.0);
        for _ in 0..19 {
            s.record(Validation::Reject);
        }
        assert_eq!(s.app_score(), SCORE_APP_REJECT_SHARE_WEIGHT);
        for _ in 0..20 {
            s.record(Validation::Accept);
        }
        assert_eq!(s.app_score(), SCORE_APP_REJECT_SHARE_WEIGHT / 2.0);
        s.record(Validation::Ignore);
        assert_eq!(s.total(), 41);
    }

    #[test]
    fn late_rejects_reach_the_graylist() {
        // The rejected share alone never does: it floors at -50.
        let mut s = PeerStats::default();
        for _ in 0..1000 {
            s.record(Validation::Reject);
        }
        assert!(s.app_score() > SCORE_GRAYLIST_THRESHOLD);
        assert!(s.app_score() + late_reject_score(2.0) > SCORE_GRAYLIST_THRESHOLD - 50.0);
        assert!(late_reject_score(3.0) < SCORE_GRAYLIST_THRESHOLD);
        assert!(late_reject_score(2.0) > SCORE_GRAYLIST_THRESHOLD);
    }

    #[test]
    fn ignore_floods_cost_score_past_the_threshold() {
        let t = provisional::SCORE_IGNORE_FLOOD_THRESHOLD;
        assert_eq!(ignore_flood_score(0.0, t), 0.0);
        assert_eq!(ignore_flood_score(t, t), 0.0);
        assert!(ignore_flood_score(t + 10.0, t) < 0.0);
        // About 900 ignored messages over the threshold graylist a peer.
        assert!(ignore_flood_score(t + 900.0, t) < SCORE_GRAYLIST_THRESHOLD);
        assert!(ignore_flood_score(t + 800.0, t) > SCORE_GRAYLIST_THRESHOLD);
    }
}
