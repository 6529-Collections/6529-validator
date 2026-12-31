//! A single private calendar lists two gateways for a LOCKED line.
//! The earlier entries and the ordinary one-contract rule stay unchanged.
use super::CALENDAR_ROW;
use crate::{
    eth_lines::{EthLineParam, EthLineRole},
    hash::keccak256,
    params::{ETH_LINE_BASE, MAX_LINE_CONTRACTS, OUTBOX_OPEN_REGISTER, OUTBOX_VALUE_REGISTER},
    rules::Rules,
    schedule::{Entry, Schedule},
};
use std::sync::OnceLock;

/// Only the exact schedule can supply this marker to the test clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trial(());

fn profile() -> &'static (Vec<Entry>, Rules) {
    static EXACT: OnceLock<(Vec<Entry>, Rules)> = OnceLock::new();
    EXACT.get_or_init(|| {
        let usual = super::calendar(&super::clock_genesis());
        let mut rows = usual.entries().to_vec();
        let last = rows.pop().unwrap();
        assert_eq!(last.rule_version, CALENDAR_ROW);
        let mut settings = vec![
            (MAX_LINE_CONTRACTS, vec![2]),
            (OUTBOX_VALUE_REGISTER, 1u16.to_be_bytes().to_vec()),
            (OUTBOX_OPEN_REGISTER, 2u16.to_be_bytes().to_vec()),
        ];
        for i in [1u8, 2, 4, 5, 6] {
            let line = EthLineParam {
                account: [i; 20],
                code_hash: if i == 5 { keccak256(b"6529.Test.GatewaySuccessor.v1") } else { [40 + i; 32] },
                role: if matches!(i, 4 | 5) { EthLineRole::W6529_GATEWAY } else { EthLineRole::CONSUMPTION_REGISTER },
                rank: 1,
                share: 1,
                last_block: 0,
            };
            settings.push((ETH_LINE_BASE + u16::from(i), line.encode().to_vec()));
        }
        settings.sort_by_key(|p| p.0);
        let mut r = usual.rules_at(last.activation_slot).unwrap().clone();
        r.apply_params(&settings).unwrap();
        r.gateway_trial = Some(Trial(()));
        let mut params = last.params;
        params.retain(|(k, _)| !settings.iter().any(|p| p.0 == *k));
        params.extend(settings);
        params.sort_by_key(|p| p.0);
        rows.push(Entry::new(CALENDAR_ROW, params, last.activation_slot, last.activation_time_ms));
        (rows, r)
    })
}

pub fn calendar() -> Schedule {
    Schedule::action_clock(profile().0.clone())
}

pub(crate) fn select(entries: &[Entry]) -> Option<Trial> {
    // The ordinary calendar built inside profile() never sets this value.
    let last = entries.last()?;
    if last.rule_version != CALENDAR_ROW
        || !last.params.iter().any(|(k, v)| *k == MAX_LINE_CONTRACTS && v.as_slice() == [2])
    {
        return None;
    }
    (entries == profile().0.as_slice()).then_some(Trial(()))
}

/// Recheck all derived rules too. Copying the marker to a changed
/// network, list, authority or price table grants no new capacity.
pub fn active(r: &Rules) -> bool {
    r.gateway_trial.is_some() && super::active(r) && r == &profile().1
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::actions;

    fn refused(schedule: Schedule) {
        assert!(!active(schedule.rules_at(u64::MAX).unwrap()));
        let faults = schedule.check();
        assert!(faults.iter().any(|f| f.contains("maxLineContracts is 1")), "{faults:?}");
    }

    #[test]
    fn gateway_successor_needs_the_whole_test_calendar() {
        let ordinary = actions::calendar(&actions::clock_genesis());
        let trial = calendar();
        assert!(trial.check().is_empty(), "{:?}", trial.check());
        let rows = trial.entries();
        assert_eq!(rows.len(), 20);
        assert_eq!(rows[..19], ordinary.entries()[..19]);
        for i in 0..19 {
            assert_eq!(trial.rules(i), ordinary.rules(i));
            assert!(!active(trial.rules(i).unwrap()));
        }
        let final_row = trial.rules(19).unwrap();
        assert!(active(final_row));
        assert_eq!(final_row.max_line_contracts, 2);
        assert!(!actions::store_profile(final_row));
        assert!(final_row.faults().is_empty());

        // Matching bytes on the ordinary reader do not select a trial.
        let ordinary = Schedule::new(rows.to_vec(), actions::NET);
        assert!(!active(ordinary.rules_at(u64::MAX).unwrap()));
        assert!(ordinary.check().iter().any(|m| m.contains("invalid rights and allowances")));
        let mut old = rows.to_vec();
        old[4].program_ids_root = [91; 32];
        refused(Schedule::action_clock(old));
        let mut other = actions::store_calendar().entries().to_vec();
        other[19] = rows[19].clone();
        refused(Schedule::action_clock(other));

        for key in [MAX_LINE_CONTRACTS, ETH_LINE_BASE + 5, OUTBOX_OPEN_REGISTER] {
            let mut altered = rows.to_vec();
            let e = altered.pop().unwrap();
            let mut p = e.params;
            let (_, value) = p.iter_mut().find(|(k, _)| *k == key).unwrap();
            match key {
                MAX_LINE_CONTRACTS => value[0] = 3,
                OUTBOX_OPEN_REGISTER => value[1] = 6,
                _ => value[32] ^= 1,
            }
            altered.push(Entry::new(e.rule_version, p, e.activation_slot, e.activation_time_ms));
            refused(Schedule::action_clock(altered));
        }
        let mut other_net = final_row.clone();
        other_net.network_id = [2; 32];
        assert!(!active(&other_net));
        let mut changed = final_row.clone();
        changed.eth_line_params[4].role = EthLineRole::ASSET_ESCROW;
        assert!(!active(&changed));
        assert!(changed.faults().iter().any(|f| f.contains("maxLineContracts is 1")));
        let mut unmarked = final_row.clone();
        unmarked.gateway_trial = None;
        assert!(!active(&unmarked));
        assert!(unmarked.faults().iter().any(|f| f.contains("maxLineContracts is 1")));
    }
}
