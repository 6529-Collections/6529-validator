//! When this node rebuilds the lease of the days before today (conformance
//! I14), and what it takes for the days before its chain's first day.
//!
//! The lease says which accounts voted in a cycle from N - 7 to N
//! (`protocol::lease`), and so who is on each day's roster. A node that was
//! live through those days holds it. One that was not (new with its own
//! history, or back after days away) takes their signers from peers' FINAL
//! certificates, once per process: the `certs` part.
//!
//! A node can also hold a lease of its own and still lack most of the week:
//! a new computer that heard one day's votes before it had weights and
//! peers, or a join from a checkpoint a week old. Its roster then lacks
//! every account that voted only earlier in the week, its W is smaller than
//! the network's, and it can call a day agreed that the network does not
//! (P53 §6.6, §7.2: a node not live in a cycle takes its signers from
//! certificates). Two things show it, and the shell passes `short` when
//! both hold: its lease holds no entry at all for a day of the week before
//! today on which the network ran ([`missed_days`]: it heard nothing that
//! day), and a certificate it checks on another validator's roster lists
//! accounts the lease doesn't hold live ([`Beside::short`]). The `refill`
//! part then asks peers for the week's certificates again, as the `certs`
//! part does. It runs at most once per day, apart from trying again, while
//! the lease stays short, a job that was lost ([`RETRY_SECS`] later) or that
//! no peer served (after a wait that doubles up to four times,
//! [`refill_wait`]). Its entries are the catch-up's own, the signers
//! of certificates that verify against a roster most of the peers asked
//! serve, so a refill adds only accounts that voted.
//!
//! Votes are public, so anyone can wrap the day's votes in a certificate
//! on a made-up roster that lists every key the grants hold: the roster
//! alone can't tell a short lease from a false one. The missed day can: a
//! node that heard every day of the week has nothing a refill would add,
//! and such a certificate never starts one there.
//!
//! On a later chain (D168) the days before its first day F are the old
//! chain's. Every node keeps its lease across the switch, so chain 2's first
//! week weighs the accounts that voted in chain 1's last week. Their
//! certificates are gone (every node dropped them at the switch) and their
//! signatures do not verify under the new network ID, so no peer's word on
//! them can be checked. One record can: the chain's first checkpoint names
//! day F's roster by its root, and every account that roster lists was live
//! on F, which for one that did not vote on F means a vote in the old
//! chain's last week. A node with no vote of F - 1 (it was not live on the
//! old chain's last day) records each of those accounts as voting on F - 1
//! ([`seed_before_chain`]): the `seed` part. That is exact for every account
//! that voted on the old chain's last day; one that stopped earlier stays
//! live here until F + 6, where the network drops it sooner, so this node's
//! `W` is larger, never smaller, for every day it builds a roster of from
//! then on, and it calls a day agreed no sooner than the network. (A seed
//! from a later checkpoint X, when F was not STRONG, leaves out an account
//! the network dropped before X; it is not live on any day from X on
//! either.)
//!
//! Until such a checkpoint is held (the update list carries chain 2's first
//! once day F is final), the seed waits, and only the roster is asked again.
//! The seed needs one peer and no weights; the certificates need two peers
//! and the weights that place each signer's key with its account. Whether
//! the node holds a lease of its own is looked at every pass, as before, and
//! on a later chain only over its own days, so the seed never stands in for
//! them. A seed not needed now is never needed again (the days only move
//! on, and a vote of F - 1 stays until it ages out), so it ends there.

use keys::provisional::LEASE_CYCLES;
use node_api::B32;
use serde::{Deserialize, Serialize};

/// The machine's name in the transition log and in illegal-move reports.
pub const MACHINE: &str = "lease_catchup";

/// The wait before a job that was lost, or a seed that found no roster, is
/// tried again, protocol seconds.
pub const RETRY_SECS: u64 = 600;

/// A lease is short beside another roster when more than one in
/// `SHORT_ACCOUNTS` of that roster's accounts are not live in it.
pub const SHORT_ACCOUNTS: u128 = 10;

/// Or when the accounts not live hold more than one in `SHORT_WEIGHT` of
/// those accounts' TDH: a few heavy accounts move W the most.
pub const SHORT_WEIGHT: u128 = 50;

/// The longest wait before a refill no peer served is tried again:
/// [`RETRY_SECS`] doubled at most this many times.
pub const REFILL_DOUBLINGS: u8 = 4;

/// Fixed for the run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseCfg {
    /// The chain this node runs (D168).
    pub chain: u8,
    /// Its first signed day.
    pub first_day: u32,
}

/// One part of the catch-up.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Part {
    /// Not found wanted yet; looked at every pass.
    Idle,
    /// Wanted; runs once what it needs is here.
    Wanted,
    /// The job runs.
    Running,
    /// The seed found no checkpoint or no roster: asked again when a
    /// checkpoint newer than `newest` comes (the first one, after
    /// `NoCheckpoint`), or at `retry_at`.
    Waiting {
        newest: Option<u32>,
        retry_at: u64,
    },
    /// The job was lost to a panic: tried again at `at`.
    RetryAt {
        at: u64,
    },
    Done,
}

/// The machine's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseCatchUp {
    pub certs: Part,
    pub seed: Part,
    /// The newest checkpoint day when the running job began.
    pub checkpoint: Option<u32>,
    /// The refill of a short lease: `Done` for [`Self::refill_day`], and
    /// `Idle` again on a later day.
    pub refill: Part,
    /// The day the refill last started.
    pub refill_day: Option<u32>,
    /// Refills in a row that no peer served: each waits longer
    /// ([`refill_wait`]).
    pub refill_misses: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseEvent {
    /// Each driver pass.
    Pass {
        today: u32,
        /// Some account is recorded live in the window of the eight days
        /// before today (`driver::holds_own_lease`); on a later chain only
        /// over its own days, so the seed never counts.
        holds_own: bool,
        /// The lease holds a vote of the day before the chain's first.
        voted_day_before_first: bool,
        /// The node has weights (its accounts' identities).
        weights: bool,
        peers: u32,
        /// The join is under way (its history not held yet, its walk running,
        /// or its agreed day reproduced): its walk brings the lease.
        reproducing: bool,
        newest_checkpoint: Option<u32>,
        /// A certificate checked here on another validator's roster, of
        /// today or yesterday, showed this node's lease short
        /// ([`Beside::short`]), and no refill a peer served has ended since.
        short: bool,
    },
    /// The job ended; what the seed came to, and whether any peer served a
    /// certificate of the days it asked for.
    Ended { seed: SeedOutcome, served: bool },
    /// The job panicked.
    Lost,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SeedOutcome {
    /// The job was not asked to seed.
    NotNeeded,
    Done,
    /// No checkpoint of the new chain's first week is held yet.
    NoCheckpoint,
    /// No peer served the checkpoint's roster.
    NoRoster,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeaseEffect {
    /// One job: peers' FINAL certificates of `certs_from..today` when
    /// `certs_from` is some (for the certificates part, the refill, or
    /// both), and the seed when `seed`.
    Rebuild {
        today: u32,
        certs_from: Option<u32>,
        seed: bool,
    },
    Illegal {
        from: String,
        event: String,
    },
}

impl LeaseCatchUp {
    /// The state at every start.
    pub fn start() -> Self {
        LeaseCatchUp {
            certs: Part::Idle,
            seed: Part::Idle,
            checkpoint: None,
            refill: Part::Idle,
            refill_day: None,
            refill_misses: 0,
        }
    }

    /// A refill a peer served ended on `today`.
    pub fn refilled_on(&self, today: u32) -> bool {
        self.refill == Part::Done && self.refill_day == Some(today)
    }

    /// The catch-up and the seed are over in this process, and no refill
    /// runs or waits to be tried again: a pass changes nothing unless the
    /// lease is short.
    pub fn done(&self) -> bool {
        self.certs == Part::Done
            && self.seed == Part::Done
            && !matches!(self.refill, Part::Running | Part::RetryAt { .. })
    }

    fn running(&self) -> bool {
        self.certs == Part::Running || self.seed == Part::Running || self.refill == Part::Running
    }
}

/// Whether the days before the chain's first are to be seeded today.
pub fn seed_needed(cfg: &LeaseCfg, today: u32, voted_day_before_first: bool) -> bool {
    cfg.chain >= 2
        && cfg.first_day > 0
        && today.saturating_sub(LEASE_CYCLES + 1) < cfg.first_day
        && !voted_day_before_first
}

/// The first day whose certificates are asked of peers: never one before
/// the chain's first.
pub fn certs_from(cfg: &LeaseCfg, today: u32) -> u32 {
    let from = today.saturating_sub(LEASE_CYCLES + 1);
    if cfg.chain >= 2 {
        from.max(cfg.first_day)
    } else {
        from
    }
}

/// The wait before a refill no peer served is tried again, after `misses`
/// such refills before it: [`RETRY_SECS`], doubled for each, at most
/// [`REFILL_DOUBLINGS`] times (10 minutes to 160).
pub fn refill_wait(misses: u8) -> u64 {
    RETRY_SECS << misses.min(REFILL_DOUBLINGS)
}

/// This node's lease beside the roster another validator's certificate of
/// a day was made on, that certificate checked here. The roster's accounts
/// are those this node's own resolution of the day gives its keys, never
/// those the peer's Roster object names (AGREE-01); a key it can't place is
/// left out. The weights are this node's own TDH of the day before.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Beside {
    /// The roster's accounts.
    pub accounts: u128,
    /// Of them, those not live for the day in this node's lease.
    pub missing: u128,
    /// The accounts' TDH.
    pub weight: u128,
    /// The TDH of those not live.
    pub missing_weight: u128,
}

impl Beside {
    /// Counts `accounts` (account, TDH) against the lease for `day`.
    pub fn of(lease: &protocol::lease::LeaseBook, day: u32, accounts: &[(B32, u64)]) -> Beside {
        let mut b = Beside::default();
        for (cid, w) in accounts {
            b.accounts += 1;
            b.weight += u128::from(*w);
            if !lease.is_live(cid, day) {
                b.missing += 1;
                b.missing_weight += u128::from(*w);
            }
        }
        b
    }

    /// The lease is short: more than one in [`SHORT_ACCOUNTS`] of the
    /// accounts, or more than one in [`SHORT_WEIGHT`] of their TDH, is not
    /// live in it. Nodes that held every final certificate of the week
    /// differ by a few light accounts at most (P53 §6.6), and a heavy one
    /// missing moves W the most.
    pub fn short(&self) -> bool {
        self.missing * SHORT_ACCOUNTS > self.accounts || self.missing_weight * SHORT_WEIGHT > self.weight
    }
}

/// The days of the week before `today` (from `today - LEASE_CYCLES`, never
/// before `ran_from`, the first day the network surely ran) on which the
/// lease holds no entry for any account: days this node heard no vote of
/// and took no certificate of. Ascending.
pub fn missed_days(lease: &protocol::lease::LeaseBook, today: u32, ran_from: u32) -> Vec<u32> {
    let from = today.saturating_sub(LEASE_CYCLES).max(ran_from);
    // A network that runs from today or later has missed no day here (and a
    // range from past its end panics).
    if from >= today {
        return Vec::new();
    }
    let mut held = std::collections::BTreeSet::new();
    for (_, days) in lease.iter() {
        held.extend(days.range(from..today).copied());
    }
    (from..today).filter(|d| !held.contains(d)).collect()
}

/// The shell's `short`: a certificate of today or yesterday checked on
/// another validator's roster showed the lease short (`seen`, its day), and
/// `missed`, the lease's [`missed_days`], is not empty. A node that holds
/// some entry for every day of the week relies on vote sync and the final
/// certificates of each day (P53 §6.6) and never refills, however short a
/// roster makes it look.
pub fn short_now(seen: Option<u32>, missed: &[u32], today: u32) -> bool {
    seen.is_some_and(|d| d.saturating_add(1) >= today) && !missed.is_empty()
}

/// After a lease job that filled in days of `missed` (the [`missed_days`]
/// before it), whether this node also takes the exclusion timeline from
/// peers' certificates, as a joining node does (P53 §13.1): when it heard
/// nothing of the week's first day either, so it is new this week or back
/// after days away. A node off for one day in the middle of the week keeps
/// the book it kept, as before.
pub fn away_at_week_start(missed: &[u32], today: u32, ran_from: u32) -> bool {
    missed.first() == Some(&today.saturating_sub(LEASE_CYCLES).max(ran_from))
}

/// The lease entries the seed records: each account of `cids` (the chain's
/// first checkpoint's roster), once, as voting on the day before the
/// chain's first. Ascending.
pub fn seed_before_chain(cids: &[B32], first_day: u32) -> Vec<(B32, u32)> {
    let day = first_day.saturating_sub(1);
    let mut out: Vec<(B32, u32)> = cids.iter().map(|c| (*c, day)).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// A part's next state at a pass, and whether its job starts now. `off`:
/// what it becomes when not wanted (Idle for the certificates, looked at
/// again next pass; Done for the seed, never wanted again).
fn part_at_pass(p: Part, wanted: bool, off: Part, can_run: bool, newer: bool, now: u64) -> (Part, bool) {
    match p {
        Part::Running | Part::Done => (p, false),
        _ if !wanted => (off, false),
        Part::Idle | Part::Wanted if can_run => (Part::Running, true),
        Part::Idle | Part::Wanted => (Part::Wanted, false),
        Part::Waiting { retry_at, .. } if can_run && (newer || now >= retry_at) => (Part::Running, true),
        Part::RetryAt { at } if can_run && now >= at => (Part::Running, true),
        Part::Waiting { .. } | Part::RetryAt { .. } => (p, false),
    }
}

/// One step. Pure.
pub fn step(cfg: &LeaseCfg, s: LeaseCatchUp, e: LeaseEvent, now: u64) -> (LeaseCatchUp, Vec<LeaseEffect>) {
    match e {
        LeaseEvent::Pass {
            today,
            holds_own,
            voted_day_before_first,
            weights,
            peers,
            reproducing,
            newest_checkpoint,
            short,
        } => {
            let mut n = s;
            let seed_wanted = seed_needed(cfg, today, voted_day_before_first);
            let newer = match n.seed {
                Part::Waiting { newest, .. } => newest_checkpoint > newest,
                _ => false,
            };
            let free = !reproducing && !n.running();
            let two = peers >= protocol::reports::HISTORY_PEERS_MIN as u32;
            let (certs, run_certs) = part_at_pass(n.certs, !holds_own, Part::Idle, free && weights && two, false, now);
            let (seed, run_seed) = part_at_pass(n.seed, seed_wanted, Part::Done, free && peers >= 1, newer, now);
            // Done for its day only: a later day may run it again.
            let refill = match n.refill {
                Part::Done if n.refill_day.is_none_or(|d| d < today) => Part::Idle,
                p => p,
            };
            let (refill, run_refill) = part_at_pass(refill, short, Part::Idle, free && weights && two, false, now);
            n.certs = certs;
            n.seed = seed;
            n.refill = refill;
            if !(run_certs || run_seed || run_refill) {
                return (n, vec![]);
            }
            n.checkpoint = newest_checkpoint;
            if run_refill {
                n.refill_day = Some(today);
            }
            let effect = LeaseEffect::Rebuild {
                today,
                certs_from: (run_certs || run_refill).then(|| certs_from(cfg, today)),
                seed: run_seed,
            };
            (n, vec![effect])
        }
        LeaseEvent::Ended { seed, served } if s.running() => {
            let mut n = s;
            if n.certs == Part::Running {
                n.certs = Part::Done;
            }
            if n.refill == Part::Running {
                if served {
                    n.refill = Part::Done;
                    n.refill_misses = 0;
                } else {
                    n.refill = Part::RetryAt { at: now + refill_wait(n.refill_misses) };
                    n.refill_misses = n.refill_misses.saturating_add(1);
                }
            }
            if n.seed == Part::Running {
                n.seed = match seed {
                    SeedOutcome::Done | SeedOutcome::NotNeeded => Part::Done,
                    SeedOutcome::NoCheckpoint | SeedOutcome::NoRoster => {
                        Part::Waiting { newest: n.checkpoint, retry_at: now + RETRY_SECS }
                    }
                };
            }
            (n, vec![])
        }
        LeaseEvent::Lost if s.running() => {
            let retry = |p: Part| if p == Part::Running { Part::RetryAt { at: now + RETRY_SECS } } else { p };
            (LeaseCatchUp { certs: retry(s.certs), seed: retry(s.seed), refill: retry(s.refill), ..s }, vec![])
        }
        LeaseEvent::Ended { .. } | LeaseEvent::Lost => {
            let event = if matches!(e, LeaseEvent::Lost) { "Lost" } else { "Ended" };
            (s, vec![LeaseEffect::Illegal { from: "NotRunning".into(), event: event.into() }])
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const F: u32 = 20_765;
    const NOW: u64 = 1_000_000;
    const TWO: LeaseCfg = LeaseCfg { chain: 2, first_day: F };
    const ONE: LeaseCfg = LeaseCfg { chain: 1, first_day: 0 };

    fn pass_with(today: u32, holds_own: bool, voted: bool, peers: u32, cp: Option<u32>) -> LeaseEvent {
        LeaseEvent::Pass {
            today,
            holds_own,
            voted_day_before_first: voted,
            weights: true,
            peers,
            reproducing: false,
            newest_checkpoint: cp,
            short: false,
        }
    }

    /// A pass on chain 1 of a node that holds a lease of its own, short or
    /// not.
    fn own_pass(today: u32, short: bool) -> LeaseEvent {
        LeaseEvent::Pass {
            today,
            holds_own: true,
            voted_day_before_first: false,
            weights: true,
            peers: 2,
            reproducing: false,
            newest_checkpoint: None,
            short,
        }
    }

    fn pass(today: u32, holds_own: bool, voted: bool) -> LeaseEvent {
        pass_with(today, holds_own, voted, 2, Some(F))
    }

    fn rebuild(today: u32, certs_from: Option<u32>, seed: bool) -> Vec<LeaseEffect> {
        vec![LeaseEffect::Rebuild { today, certs_from, seed }]
    }

    #[test]
    fn chain_one_rebuilds_as_before() {
        let (s, fx) = step(&ONE, LeaseCatchUp::start(), pass(100, false, false), NOW);
        assert_eq!((s.certs, s.seed), (Part::Running, Part::Done));
        assert_eq!(fx, rebuild(100, Some(92), false));
        let (s, fx) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: true }, NOW);
        assert_eq!((s.certs, fx), (Part::Done, vec![]));
        assert!(s.done());
        // A node live through the week asks nothing, and looks again.
        let (s, fx) = step(&ONE, LeaseCatchUp::start(), pass(100, true, false), NOW);
        assert_eq!((s.certs, s.seed, fx), (Part::Idle, Part::Done, vec![]));
    }

    /// A joiner's first passes see an empty lease and no weights; its walk
    /// then brings the lease, and the certificates are not walked again
    /// (as before: minutes over Tor, ahead of the timeline on its lane).
    #[test]
    fn a_joiners_walk_brings_the_lease_and_nothing_is_walked_twice() {
        let no_weights = LeaseEvent::Pass {
            today: 100,
            holds_own: false,
            voted_day_before_first: false,
            weights: false,
            peers: 2,
            reproducing: false,
            newest_checkpoint: None,
            short: false,
        };
        let (s, fx) = step(&ONE, LeaseCatchUp::start(), no_weights, NOW);
        assert_eq!((s.certs, fx), (Part::Wanted, vec![]));
        let (s, fx) = step(&ONE, s, pass(100, true, false), NOW + 1);
        assert_eq!((s.certs, fx), (Part::Idle, vec![]));
    }

    /// A seed not needed now is never needed again, so a node live on the
    /// old chain's last day stops looking at checkpoints.
    #[test]
    fn a_seed_not_needed_ends() {
        assert_eq!(step(&TWO, LeaseCatchUp::start(), pass(F + 1, true, true), NOW).0.seed, Part::Done);
        assert_eq!(step(&TWO, LeaseCatchUp::start(), pass(F + 8, true, false), NOW).0.seed, Part::Done);
    }

    #[test]
    fn the_certificates_need_weights_two_peers_and_no_join_reproducing() {
        let with = |weights: bool, peers: u32, reproducing: bool| LeaseEvent::Pass {
            today: 100,
            holds_own: false,
            voted_day_before_first: false,
            weights,
            peers,
            reproducing,
            newest_checkpoint: None,
            short: false,
        };
        for e in [with(false, 2, false), with(true, 1, false), with(true, 2, true)] {
            let (s, fx) = step(&ONE, LeaseCatchUp::start(), e, NOW);
            assert_eq!((s.certs, fx), (Part::Wanted, vec![]), "{e:?}");
        }
    }

    /// The gap: a node new on chain 2 asks no old-chain day, and seeds them.
    #[test]
    fn a_node_new_on_chain_two_asks_from_the_first_day_and_seeds_the_rest() {
        let (s, fx) = step(&TWO, LeaseCatchUp::start(), pass(F + 1, false, false), NOW);
        assert_eq!(fx, rebuild(F + 1, Some(F), true));
        assert_eq!((s.certs, s.seed), (Part::Running, Part::Running));
        let (s, _) = step(&TWO, s, LeaseEvent::Ended { seed: SeedOutcome::Done, served: true }, NOW);
        assert!(s.done());
    }

    /// A node that started on F heard F's votes, so it holds its own lease
    /// from F + 1; it still has no vote of F - 1, and the seed wins.
    #[test]
    fn a_needed_seed_wins_over_a_lease_of_its_own() {
        let (s, fx) = step(&TWO, LeaseCatchUp::start(), pass(F + 1, true, false), NOW);
        assert_eq!(fx, rebuild(F + 1, None, true));
        assert_eq!((s.certs, s.seed), (Part::Idle, Part::Running));
    }

    /// One peer is enough for the seed; the certificates wait for a
    /// second. On chain 2 the seed's votes of F - 1 do not count as the
    /// node's own lease (the shell looks only at the chain's own days), so
    /// they stay wanted.
    #[test]
    fn one_peer_seeds_and_the_certificates_wait_for_a_second() {
        let (s, fx) = step(&TWO, LeaseCatchUp::start(), pass_with(F + 3, false, false, 1, Some(F)), NOW);
        assert_eq!(fx, rebuild(F + 3, None, true));
        assert_eq!((s.certs, s.seed), (Part::Wanted, Part::Running));
        let (s, _) = step(&TWO, s, LeaseEvent::Ended { seed: SeedOutcome::Done, served: true }, NOW + 1);
        // Seeded: the lease holds F - 1, which on chain 2 is not its own.
        let (s, fx) = step(&TWO, s, pass_with(F + 3, false, true, 1, Some(F)), NOW + 2);
        assert_eq!(fx, vec![]);
        let (s, fx) = step(&TWO, s, pass_with(F + 3, false, true, 2, Some(F)), NOW + 3);
        assert_eq!(fx, rebuild(F + 3, Some(F), false));
        let (s, _) = step(&TWO, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: true }, NOW + 4);
        assert!(s.done());
    }

    #[test]
    fn a_node_live_on_the_old_chains_last_day_keeps_its_own_lease() {
        assert_eq!(step(&TWO, LeaseCatchUp::start(), pass(F + 1, true, true), NOW).1, vec![]);
        // Away for a week after the switch: certificates, no seed.
        assert_eq!(step(&TWO, LeaseCatchUp::start(), pass(F + 7, false, true), NOW).1, rebuild(F + 7, Some(F), false));
    }

    #[test]
    fn past_the_first_week_no_seed() {
        assert!(seed_needed(&TWO, F + 7, false));
        assert!(!seed_needed(&TWO, F + 8, false));
        assert_eq!(step(&TWO, LeaseCatchUp::start(), pass(F + 8, false, false), NOW).1, rebuild(F + 8, Some(F), false));
    }

    /// Before the update list carries the checkpoint, the seed waits, and
    /// only the roster is asked again: when a newer checkpoint comes, or
    /// every ten minutes.
    #[test]
    fn without_a_checkpoint_the_seed_waits_and_asks_only_for_the_roster() {
        let (s, _) = step(&TWO, LeaseCatchUp::start(), pass_with(F, false, false, 2, None), NOW);
        let (s, _) = step(&TWO, s, LeaseEvent::Ended { seed: SeedOutcome::NoCheckpoint, served: true }, NOW + 5);
        assert_eq!((s.certs, s.seed), (Part::Done, Part::Waiting { newest: None, retry_at: NOW + 5 + RETRY_SECS }));
        assert_eq!(step(&TWO, s, pass_with(F, true, false, 2, None), NOW + 10).1, vec![]);
        assert_eq!(
            step(&TWO, s, pass_with(F, true, false, 2, Some(F)), NOW + 10).1,
            rebuild(F, None, true),
            "a checkpoint came"
        );
        assert_eq!(step(&TWO, s, pass_with(F, true, false, 2, None), NOW + 5 + RETRY_SECS).1, rebuild(F, None, true));
        // Seeded meanwhile by the join's walk, or past the first week: done.
        assert!(step(&TWO, s, pass(F + 1, true, true), NOW + 10).0.done());
    }

    #[test]
    fn a_lost_job_is_tried_again_in_ten_minutes() {
        let (s, _) = step(&TWO, LeaseCatchUp::start(), pass(F + 1, false, false), NOW);
        let (s, _) = step(&TWO, s, LeaseEvent::Lost, NOW);
        assert_eq!(s.certs, Part::RetryAt { at: NOW + RETRY_SECS });
        assert_eq!(s.seed, Part::RetryAt { at: NOW + RETRY_SECS });
        assert_eq!(step(&TWO, s, pass(F + 1, false, false), NOW + 1).1, vec![]);
        assert_eq!(step(&TWO, s, pass(F + 1, false, false), NOW + RETRY_SECS).1, rebuild(F + 1, Some(F), true));
    }

    #[test]
    fn one_job_at_a_time_and_strays_are_reported() {
        let (s, _) = step(&TWO, LeaseCatchUp::start(), pass(F + 1, false, false), NOW);
        assert_eq!(step(&TWO, s, pass(F + 1, false, false), NOW + 1), (s, vec![]), "running: nothing more");
        let (s, fx) = step(&TWO, LeaseCatchUp::start(), LeaseEvent::Lost, NOW);
        assert_eq!(s, LeaseCatchUp::start());
        assert_eq!(fx, vec![LeaseEffect::Illegal { from: "NotRunning".into(), event: "Lost".into() }]);
    }

    /// A node that holds a lease of its own, one day of it, and sees a
    /// certificate on a roster with many accounts its lease lacks.
    #[test]
    fn a_short_lease_asks_peers_for_the_week_once_a_day() {
        let (s, fx) = step(&ONE, LeaseCatchUp::start(), own_pass(100, false), NOW);
        assert_eq!(fx, vec![], "a lease of its own, not short: nothing asked");
        let (s, fx) = step(&ONE, s, own_pass(100, true), NOW + 1);
        assert_eq!(fx, rebuild(100, Some(92), false), "the same eight days the catch-up asks for");
        assert_eq!((s.refill, s.refill_day, s.certs), (Part::Running, Some(100), Part::Idle));
        assert!(!s.done());
        // One job at a time: a short pass while it runs adds nothing.
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + 2), (s, vec![]));
        let (s, fx) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: true }, NOW + 3);
        assert_eq!((s.refill, fx), (Part::Done, vec![]));
        // Short again the same day (peers had less, or a certificate checked
        // before the refill ended): not again until the next day.
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + 4).1, vec![]);
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + 86_400).1, vec![], "the day, not the clock, counts");
        let (s2, fx) = step(&ONE, s, own_pass(101, true), NOW + 86_400);
        assert_eq!(fx, rebuild(101, Some(93), false));
        assert_eq!(s2.refill_day, Some(101));
        // Not short on the next day: it rests, and a later short day runs it.
        let (s3, fx) = step(&ONE, s, own_pass(101, false), NOW + 86_400);
        assert_eq!((s3.refill, fx), (Part::Idle, vec![]));
        assert_eq!(step(&ONE, s3, own_pass(102, true), NOW + 2 * 86_400).1, rebuild(102, Some(94), false));
    }

    #[test]
    fn a_refill_needs_weights_two_peers_and_no_join_and_a_lost_one_waits_ten_minutes() {
        let with = |weights: bool, peers: u32, reproducing: bool| LeaseEvent::Pass {
            today: 100,
            holds_own: true,
            voted_day_before_first: false,
            weights,
            peers,
            reproducing,
            newest_checkpoint: None,
            short: true,
        };
        for e in [with(false, 2, false), with(true, 1, false), with(true, 2, true)] {
            let (s, fx) = step(&ONE, LeaseCatchUp::start(), e, NOW);
            assert_eq!((s.refill, s.refill_day, fx), (Part::Wanted, None, vec![]), "{e:?}");
        }
        let (s, _) = step(&ONE, LeaseCatchUp::start(), own_pass(100, true), NOW);
        let (s, _) = step(&ONE, s, LeaseEvent::Lost, NOW);
        assert_eq!(s.refill, Part::RetryAt { at: NOW + RETRY_SECS });
        assert!(!s.done());
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + RETRY_SECS - 1).1, vec![]);
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + RETRY_SECS).1, rebuild(100, Some(92), false));
    }

    /// A node with no lease of its own and a short one: one job asks once.
    #[test]
    fn the_catch_up_and_a_refill_share_one_job() {
        let e = LeaseEvent::Pass {
            today: 100,
            holds_own: false,
            voted_day_before_first: false,
            weights: true,
            peers: 2,
            reproducing: false,
            newest_checkpoint: None,
            short: true,
        };
        let (s, fx) = step(&ONE, LeaseCatchUp::start(), e, NOW);
        assert_eq!(fx, rebuild(100, Some(92), false));
        assert_eq!((s.certs, s.refill), (Part::Running, Part::Running));
        let (s, _) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: true }, NOW);
        assert_eq!((s.certs, s.refill), (Part::Done, Part::Done));
        assert!(s.done());
    }

    /// A refill no peer served is tried again after a wait that doubles up
    /// to four times, and a served one resets it; the day's refill then
    /// rests.
    #[test]
    fn a_refill_no_peer_served_waits_doubling_up_to_four_times() {
        assert_eq!((0..6).map(refill_wait).collect::<Vec<_>>(), vec![600, 1200, 2400, 4800, 9600, 9600]);
        let (s, _) = step(&ONE, LeaseCatchUp::start(), own_pass(100, true), NOW);
        let (s, _) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: false }, NOW);
        assert_eq!((s.refill, s.refill_misses), (Part::RetryAt { at: NOW + 600 }, 1));
        assert!(!s.done());
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + 599).1, vec![]);
        let (s, fx) = step(&ONE, s, own_pass(100, true), NOW + 600);
        assert_eq!(fx, rebuild(100, Some(92), false), "the same day, as a retry");
        let (s, _) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: false }, NOW + 700);
        assert_eq!((s.refill, s.refill_misses), (Part::RetryAt { at: NOW + 700 + 1200 }, 2));
        // No longer short: it rests, and keeps the count.
        let (r, fx) = step(&ONE, s, own_pass(100, false), NOW + 5_000);
        assert_eq!((r.refill, r.refill_misses, fx), (Part::Idle, 2, vec![]));
        let (s, _) = step(&ONE, s, own_pass(100, true), NOW + 1_900);
        let (s, _) = step(&ONE, s, LeaseEvent::Ended { seed: SeedOutcome::NotNeeded, served: true }, NOW + 2_000);
        assert_eq!((s.refill, s.refill_misses), (Part::Done, 0));
        assert!(s.refilled_on(100) && !s.refilled_on(101));
        assert_eq!(step(&ONE, s, own_pass(100, true), NOW + 3_000).1, vec![]);
    }

    #[test]
    fn beside_a_roster_short_by_more_than_a_tenth_of_its_accounts_or_a_fiftieth_of_its_tdh() {
        let day = 20_772;
        let roster: Vec<(B32, u64)> = (1..=20u8).map(|n| ([n; 32], 100)).collect();
        let mut lease = protocol::lease::LeaseBook::new();
        // Live through the week before, by votes of different days.
        for n in 1..=18u8 {
            lease.record([n; 32], day - u32::from(n % 8));
        }
        let b = Beside::of(&lease, day, &roster);
        assert_eq!((b.accounts, b.missing, b.weight, b.missing_weight), (20, 2, 2_000, 200));
        assert!(b.short(), "2 of 20 is a tenth, but 200 of 2,000 TDH is past a fiftieth");
        // Two light accounts missing: neither bar is passed.
        let mut light: Vec<(B32, u64)> = (1..=18u8).map(|n| ([n; 32], 1_000)).collect();
        light.extend([([19; 32], 10), ([20; 32], 10)]);
        assert!(!Beside::of(&lease, day, &light).short(), "2 of 20, 20 of 18,020 TDH");
        // One heavy account missing is short by weight alone.
        let mut heavy = light.clone();
        heavy[19].1 = 1_000;
        assert!(Beside::of(&lease, day, &heavy).short());
        // Three of twenty: short by accounts, whatever the weights.
        let mut thin = protocol::lease::LeaseBook::new();
        for n in 1..=17u8 {
            thin.record([n; 32], day - 1);
        }
        assert!(Beside::of(&thin, day, &light).short());
        // An entry eight days back is not live.
        thin.record([18; 32], day - 8);
        assert_eq!(Beside::of(&thin, day, &light).missing, 3);
        // A lease with more accounts than the roster is not short.
        for n in 18..=40u8 {
            thin.record([n; 32], day);
        }
        assert!(!Beside::of(&thin, day, &light).short());
        assert!(!Beside::of(&protocol::lease::LeaseBook::new(), day, &[]).short(), "an empty roster says nothing");
    }

    /// A certificate that wraps the day's public votes in a roster padded
    /// with every key the grants hold looks the same to a node that heard
    /// every day and to one that heard one: only the missed day tells them
    /// apart, and the shell asks peers only when both hold.
    #[test]
    fn a_padded_roster_starts_no_refill_on_a_node_that_heard_every_day() {
        let today = 20_772;
        let mut heard = protocol::lease::LeaseBook::new();
        let mut one_day = protocol::lease::LeaseBook::new();
        for n in 1..=10u8 {
            heard.record([n; 32], today - 1 - u32::from(n % 7));
            one_day.record([n; 32], today - 1);
        }
        // Ten live accounts, and ten more every grant lists that never voted.
        let padded: Vec<(B32, u64)> = (1..=20u8).map(|n| ([n; 32], 100)).collect();
        for lease in [&heard, &one_day] {
            assert!(Beside::of(lease, today, &padded).short(), "the roster alone can't tell them apart");
        }
        assert!(missed_days(&heard, today, 0).is_empty(), "heard every day: no refill");
        assert_eq!(missed_days(&one_day, today, 0).len(), 6, "one day heard: the refill runs");
    }

    #[test]
    fn short_now_needs_a_fresh_short_roster_and_a_missed_day() {
        let today = 20_772;
        let missed = [today - 7, today - 6];
        assert!(short_now(Some(today), &missed, today));
        assert!(short_now(Some(today - 1), &missed, today), "yesterday's certificate");
        assert!(!short_now(Some(today - 2), &missed, today), "older says nothing of today");
        assert!(!short_now(None, &missed, today));
        assert!(!short_now(Some(today), &[], today), "it heard every day");
    }

    #[test]
    fn the_exclusion_timeline_after_a_refill_when_the_week_began_without_this_node() {
        let today = 20_772;
        assert!(away_at_week_start(&(today - 7..today - 1).collect::<Vec<_>>(), today, 0), "new this week");
        assert!(away_at_week_start(&[today - 7], today, 0));
        assert!(!away_at_week_start(&[today - 3], today, 0), "off one day in the middle");
        assert!(!away_at_week_start(&[], today, 0));
        // The network's first days are the week's start when it ran less.
        assert!(away_at_week_start(&[today - 2, today - 1], today, today - 2));
        assert!(!away_at_week_start(&[today - 1], today, today - 2));
    }

    #[test]
    fn the_days_of_the_week_the_lease_holds_nothing_of() {
        let today = 20_772;
        let mut lease = protocol::lease::LeaseBook::new();
        assert_eq!(missed_days(&lease, today, 0), (today - 7..today).collect::<Vec<_>>(), "a new node");
        // One day heard, the tester's new computer.
        lease.record([1; 32], today - 1);
        lease.record([2; 32], today - 1);
        assert_eq!(missed_days(&lease, today, 0), (today - 7..today - 1).collect::<Vec<_>>());
        // Not before the network ran, and today's votes are not the week's.
        assert_eq!(missed_days(&lease, today, today - 3), vec![today - 3, today - 2]);
        lease.record([3; 32], today);
        assert_eq!(missed_days(&lease, today, today - 1), Vec::<u32>::new());
        assert_eq!(missed_days(&lease, today, today), Vec::<u32>::new());
        assert_eq!(missed_days(&lease, today, today + 2), Vec::<u32>::new(), "from past today: no panic");
        // A node that heard every day, any account on each.
        for d in today - 7..today {
            lease.record([(d % 5) as u8 + 10; 32], d);
        }
        assert!(missed_days(&lease, today, 0).is_empty());
        // An entry eight days back is outside the week.
        let mut old = protocol::lease::LeaseBook::new();
        old.record([1; 32], today - 8);
        assert_eq!(missed_days(&old, today, 0).len(), 7);
        assert!(missed_days(&old, 3, 0) == vec![0, 1, 2], "the first days of the calendar");
    }

    #[test]
    fn the_seed_records_each_account_once_on_the_day_before_the_first() {
        let (a, b) = ([0xaa; 32], [0xbb; 32]);
        assert_eq!(seed_before_chain(&[b, a, b], F), vec![(a, F - 1), (b, F - 1)]);
        // Each account seeded is live through F + 6 and not after.
        let mut lease = protocol::lease::LeaseBook::new();
        for (c, d) in seed_before_chain(&[a], F) {
            lease.record(c, d);
        }
        assert!((F..=F + 6).all(|n| lease.is_live(&a, n)));
        assert!(!lease.is_live(&a, F + 7));
    }
}
