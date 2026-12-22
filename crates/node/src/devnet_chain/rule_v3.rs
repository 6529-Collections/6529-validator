//! A devnet's launch values when its release schedule starts rule version
//! 3 (`devnet init --chain --rule-day 3=+D`).
//!
//! A devnet's launch values sit at the edge of two of 3.2's rules
//! ([`super::rules`]): `systemWorkBps` is the least at which the worst day's
//! system work fits 70% of the day's system budget, and `systemChunkItems`
//! the most at which a block's system commit stays within 2% of the vote
//! deadline, both under rule version 1. Rule version 3's entry, the core's
//! (`chain_tx::schedule::RULE_V3_ENTRY`), turns on linear vesting and
//! raises the best-effort walk's share of the system budget to 2,000 bps:
//! the worst day's settle costs more and a block's system commit writes
//! more records. So with those values the core refuses rule version 3's
//! entry for one or both of these rules.
//!
//! A devnet given a rule version 3 day starts instead from values that pass
//! under rule versions 1 to 3 ([`launch`]): `systemWorkBps` raised by 100
//! at a time until rule version 3's worst day fits, and `systemChunkItems`
//! the most the commit rule allows under each. Nothing else changes. Entry
//! 0 carries them and rule version 3's entry stays the core's, so the
//! devnet runs the entry a release ships. They are read from the rule
//! values the devnet's clock gives, whatever its slot.
//!
//! A devnet without a rule version 3 day keeps [`super::rules`]' values,
//! and its files byte for byte. The main chain's values never come here.

use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};

/// The fewest slots a day at which rule version 3's worst day fits the
/// system budget at 10,000 bps or less: a slot of 300 protocol seconds or
/// less. A devnet's slot, the shortest or a set one, is 10,800 / k protocol
/// seconds, so its days hold 8 k slots: 240, the most below this, leaves no
/// room.
pub const MIN_SLOTS_A_DAY_V3: u64 = 288;

/// The shortest cycle whose shortest slot ([`super::slot_ms`]) gives
/// [`MIN_SLOTS_A_DAY_V3`]: 300 protocol seconds, 2 real seconds. Below it
/// the slot is 360 seconds.
pub const MIN_CYCLE_SECONDS_V3: u32 = 576;

/// 3.2's system budget rule, as `Rules::faults` words it.
const BUDGET: &str = "systemWorkBps holds the worst day's system work within 70%";

/// Whether `rule_days` (`--rule-day`) start rule version 3.
pub fn has_rule_v3(rule_days: &[(u32, u32)]) -> bool {
    rule_days.iter().any(|(v, _)| *v == 3)
}

/// Entry 0 of `r` at the start of its `issuanceStartDay`, T0's day as on a
/// devnet, then rule version 2's and rule version 3's entries a day apart,
/// each the core's (`rule_entry`): the rule sets 3.2 holds a devnet's
/// values to, on whichever days the devnet gives them.
pub fn with_rule_v3(r: &Rules) -> Result<Schedule, String> {
    let t0_day = r.issuance_start_day;
    let mut entries = vec![Entry::new(1, r.params(), 0, u64::from(t0_day) * DAY_MS)];
    for (version, after) in [(2u32, 1u32), (3, 2)] {
        let day = t0_day.checked_add(after).ok_or("a rule day past u32")?;
        let e = rule_entry(&Schedule::new(entries.clone(), r.network_id), version, Some(day))
            .map_err(|w| format!("rule version {version}: {w}"))?;
        entries.push(e);
    }
    Ok(Schedule::new(entries, r.network_id))
}

/// The faults the core finds in [`with_rule_v3`] of `r`.
pub fn faults_under_v3(r: &Rules) -> Result<Vec<String>, String> {
    Ok(with_rule_v3(r)?.check())
}

/// The launch values of a devnet whose release schedule starts rule
/// version 3, from `launch`, the values of its clock ([`super::rules`]):
/// `systemChunkItems` the most 3.2's commit rule allows under each of rule
/// versions 1 to 3, and `systemWorkBps` the least, in steps of 100 from
/// `launch`'s, at which the core refuses nothing in [`with_rule_v3`].
/// `Err` says what it still refuses when no budget up to 10,000 bps
/// passes.
pub fn launch(launch: &Rules) -> Result<Rules, String> {
    let mut r = launch.clone();
    loop {
        let sched = with_rule_v3(&r)?;
        let sets = (0..sched.entries().len()).filter_map(|i| sched.rules(i));
        r.system_chunk_items = sets.map(Rules::most_system_chunk_items).min().ok_or("no entry 0")?;
        let faults = faults_under_v3(&r)?;
        if faults.is_empty() {
            return Ok(r);
        }
        let budget = faults.iter().all(|f| f.contains(BUDGET));
        if budget && r.system_work_bps >= 10_000 {
            return Err(format!(
                "rule version 3's daily system work doesn't fit a chain day of {} slots of {} s at any system \
                 budget: it takes {MIN_SLOTS_A_DAY_V3} slots a day or more, slots of 300 s or less, which the \
                 shortest slot gives from cycles of {MIN_CYCLE_SECONDS_V3} seconds",
                DAY_MS / u64::from(r.slot_ms.max(1)),
                r.slot_ms / 1_000
            ));
        }
        if !budget {
            return Err(format!("no launch values pass 3.2's checks under rule version 3: {}", faults.join("; ")));
        }
        r.system_work_bps = (r.system_work_bps + 100).min(10_000);
    }
}

/// A devnet chain's `rules` and its genesis file `schedule`
/// ([`super::rules`], [`super::schedule`] of `first_day`): as they are
/// unless `rule_days` start rule version 3, else [`launch`]'s values and
/// their entry 0, at the same T0.
pub fn refit(
    rules: Rules,
    schedule: Vec<u8>,
    first_day: u32,
    rule_days: &[(u32, u32)],
) -> Result<(Rules, Vec<u8>), String> {
    if !has_rule_v3(rule_days) {
        return Ok((rules, schedule));
    }
    let fit = launch(&rules)?;
    let (file, _) = super::schedule(&fit, first_day)?;
    Ok((fit, file))
}
