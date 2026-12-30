//! The Ethereum fork horizon a node reads by: the Unix time from which it
//! takes no Ethereum header, beacon update or log, since a fork from then
//! on may change what they mean (P52 TP11). The rule set in force on the
//! 6529 chain's schedule sets it (ethKnownUntil, key 0x1203, from rule
//! version 13, the rule sets that run the Ethereum input), whether earlier
//! or later than this release's date; with no such rule set in force, this
//! release's date ([`FALLBACK`]).
//!
//! Every reader takes it from [`eth_horizon`]: the scan, the light client,
//! the daily inputs' check, the alerts, the status and the page (through
//! the node's `eth_horizon` cell, [`node_api::EthHorizon`]), and the
//! command line from the release's own schedule ([`of_release`]).

use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;
use chain_tx::schedule::{decode_schedule_file, node_schedule, Schedule};
use node_api::{EthHorizon, NetworkKind};

/// This release's date, 2027-01-15 00:00:00 UTC, the earliest reported for
/// Ethereum's next fork: the horizon where no rule set in force sets one.
pub const FALLBACK: u64 = node_api::UPDATE_BY_UNIX;

/// The horizon rule set `rules` sets: its ethKnownUntil when it runs the
/// Ethereum input, else [`FALLBACK`] (rule versions 1 to 12 carry the key's
/// default, which reads nothing; no rule set at all, the same).
#[must_use]
pub fn of_rules(rules: Option<&Rules>) -> u64 {
    rules.filter(|r| r.eth_input()).map_or(FALLBACK, |r| r.eth_known_until)
}

/// The horizon in force at Unix time `now` (seconds) on `schedule`: the
/// rule set in force in the slot then in progress ([`of_rules`]).
#[must_use]
pub fn eth_horizon(schedule: &Schedule, now: u64) -> u64 {
    of_rules(schedule.slot_at_ms(now.saturating_mul(1_000)).and_then(|s| schedule.rules_at(s)))
}

/// The horizon in force at `now` on this release's own schedule (the file
/// every node of the release runs, `release_schedule::CARRIED`), built as
/// a node builds the schedule it runs ([`of_file`]): what the command line
/// says with no node running.
#[must_use]
pub fn of_release(now: u64) -> u64 {
    let network_id = chain_node::genesis::carried().map_or(ZERO32, |h| h.network_id);
    of_file(chain_node::release_schedule::CARRIED, network_id, now)
}

/// The horizon in force at `now` on the schedule a node of network
/// `network_id` builds from the release schedule file `file`:
/// `node_schedule` over the file's own entry 0, as
/// `chain_node::genesis::run_schedule` builds it over the genesis's.
/// [`FALLBACK`] for a file that does not decode, or a schedule a node
/// refuses (it runs no chain then).
#[must_use]
pub fn of_file(file: &[u8], network_id: B32, now: u64) -> u64 {
    let Ok(entries) = decode_schedule_file(file) else { return FALLBACK };
    let Some(entry0) = entries.first() else { return FALLBACK };
    match node_schedule(&entries, &[], entry0, network_id) {
        Ok(s) => eth_horizon(&s, now),
        Err(_) => FALLBACK,
    }
}

/// The horizon a node on network `kind` shows at `now`: mainnet's, read
/// from `cell`; `None` on a devnet, whose own Ethereum has no fork date.
pub(crate) fn on_network(kind: NetworkKind, cell: &EthHorizon, now: u64) -> Option<u64> {
    (kind == NetworkKind::Mainnet).then(|| cell.at(now))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use chain_tx::params::ETH_KNOWN_UNTIL;
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::{encode_schedule_file, rule_entry, with_eth_start, Entry, TEST_ETH_START};
    use std::sync::Arc;

    const NID: [u8; 32] = [7; 32];
    const DAY: u64 = 86_400;

    /// A schedule from rule version 1 to the first that runs the Ethereum
    /// input, a day apart, then one entry per `moves` (`(day, h)`: the
    /// rule set before it with ethKnownUntil set to `h`, from the start of
    /// `day`). With the day the input opens.
    pub(crate) fn schedule(moves: &[(u32, u64)]) -> (Schedule, u32) {
        let r = Rules::v1(NID);
        let t0 = r.issuance_start_day;
        let mut es = vec![Entry::new(1, r.params(), 0, u64::from(t0) * DAY_MS)];
        let mut v = 1;
        while !Schedule::new(es.clone(), NID).rules(es.len() - 1).is_some_and(Rules::eth_input) {
            v += 1;
            assert!(v < 64, "no rule version runs the Ethereum input");
            es.push(rule_entry(&Schedule::new(es.clone(), NID), v, Some(t0 + v - 1)).unwrap());
        }
        let open = t0 + v - 1;
        for &(day, h) in moves {
            let ms = u64::from(day) * DAY_MS;
            let slot = Schedule::new(es.clone(), NID).slot_at_ms(ms).unwrap();
            let mut params = es.last().unwrap().params.clone();
            params.iter_mut().find(|(k, _)| *k == ETH_KNOWN_UNTIL).unwrap().1 = h.to_be_bytes().to_vec();
            es.push(Entry::new(v, params, slot, ms));
        }
        (Schedule::new(es, NID), open)
    }

    fn at(day: u32) -> u64 {
        u64::from(day) * DAY
    }

    /// The rule set in force at Unix time `t` on `s`.
    fn rules_at(s: &Schedule, t: u64) -> &Rules {
        s.rules_at(s.slot_at_ms(t * 1_000).unwrap()).unwrap()
    }

    /// The fallback is the scan's date (the light client's, which the
    /// scan's names), 15 Jan 2027.
    #[test]
    fn the_fallback_is_the_release_date() {
        assert_eq!(FALLBACK, eth::scan::MAINNET_HORIZON);
        assert_eq!(FALLBACK, 20_833 * DAY, "2027-01-15 00:00:00 UTC");
        assert_eq!(of_rules(None), FALLBACK);
    }

    /// Before the Ethereum input opens, and before the schedule starts:
    /// the fallback. From the day it opens: the rule set's ethKnownUntil,
    /// the entry's 15 Jan.
    #[test]
    fn the_rule_set_in_force_sets_it_once_the_input_opens() {
        let (s, open) = schedule(&[]);
        assert_eq!(eth_horizon(&s, 0), FALLBACK, "before the schedule");
        assert!(!rules_at(&s, at(open) - 1).eth_input());
        assert_eq!(eth_horizon(&s, at(open) - 1), FALLBACK, "before the input opens");
        assert!(rules_at(&s, at(open)).eth_input());
        assert_eq!(eth_horizon(&s, at(open)), rules_at(&s, at(open)).eth_known_until);
        assert_eq!(eth_horizon(&s, at(open)), FALLBACK);
    }

    /// A rule entry moves it, earlier than the fallback as well as later,
    /// from its activation's slot on; the one before reads up to then.
    #[test]
    fn a_rule_moves_it_either_way_from_its_slot() {
        let (_, open) = schedule(&[]);
        let early = FALLBACK - 10 * DAY;
        let late = FALLBACK + 7 * DAY;
        let (s, _) = schedule(&[(open + 3, early), (open + 5, late)]);
        assert_eq!(eth_horizon(&s, at(open + 3) - 1), FALLBACK);
        assert_eq!(eth_horizon(&s, at(open + 3)), early, "an earlier rule wins over the fallback");
        assert_eq!(eth_horizon(&s, at(open + 5) - 1), early);
        assert_eq!(eth_horizon(&s, at(open + 5)), late, "a later rule reads past the fallback");
        assert_eq!(eth_horizon(&s, u64::MAX), late, "no overflow at the end of time");
    }

    /// A rule set that does not run the Ethereum input sets nothing, even
    /// with a value of its own.
    #[test]
    fn a_rule_set_without_the_input_sets_nothing() {
        let mut r = Rules::v1(NID);
        assert!(!r.eth_input());
        r.eth_known_until = FALLBACK - 30 * DAY;
        assert_eq!(of_rules(Some(&r)), FALLBACK);
    }

    /// The command line reads a release schedule file as a node builds the
    /// schedule it runs (`node_schedule`): a rule entry in a planted file
    /// moves the horizon from its slot, earlier than the fallback as well
    /// as later, and a file that does not decode reads the fallback. This
    /// release's own file is read the same way. Must fail: `of_file`
    /// giving the fallback whatever the file says.
    #[test]
    fn a_release_file_reads_as_the_node_builds_it() {
        let (_, open) = schedule(&[]);
        let (early, late) = (FALLBACK - 10 * DAY, FALLBACK + 7 * DAY);
        let (s, _) = schedule(&[(open + 3, early), (open + 5, late)]);
        // rule_entry leaves ethStart zero, which a node refuses.
        let es = s.entries().iter().map(|e| with_eth_start(e.clone(), &TEST_ETH_START)).collect();
        let s = Schedule::new(es, NID);
        assert_eq!(s.check(), Vec::<String>::new(), "a schedule a node runs");
        let file = encode_schedule_file(s.entries()).unwrap();
        assert_eq!(of_file(&file, NID, at(open + 3) - 1), FALLBACK);
        assert_eq!(of_file(&file, NID, at(open + 3)), early, "an earlier rule wins over the fallback");
        assert_eq!(of_file(&file, NID, at(open + 5)), late, "a later rule reads past the fallback");
        assert_eq!(of_file(b"not a schedule file", NID, at(open + 5)), FALLBACK);
        let now = at(20_800);
        let network_id = chain_node::genesis::carried().map_or(ZERO32, |h| h.network_id);
        assert_eq!(of_release(now), of_file(chain_node::release_schedule::CARRIED, network_id, now));
    }

    /// Mainnet shows the cell's horizon (the fallback before the node sets
    /// it); a devnet none.
    #[test]
    fn mainnet_shows_it_and_a_devnet_does_not() {
        let cell = EthHorizon::default();
        assert_eq!(on_network(NetworkKind::Mainnet, &cell, 0), Some(FALLBACK));
        assert_eq!(on_network(NetworkKind::Devnet, &cell, 0), None);
        let h = FALLBACK + 9 * DAY;
        cell.set(Arc::new(move |_| h));
        assert_eq!(on_network(NetworkKind::Mainnet, &cell, 0), Some(h));
        assert_eq!(on_network(NetworkKind::Devnet, &cell, 0), None);
    }
}
