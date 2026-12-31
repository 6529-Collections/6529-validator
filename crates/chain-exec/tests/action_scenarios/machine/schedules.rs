//! Only the final row of a complete alternative clock sets these
//! limits. Exercise the same signed operations on both branches.
use super::*;
use chain_tx::{
    actions::nft_limits::{self as limits, Profile},
    codes::Reject,
    hash::hex,
    params::{self, ParamError},
    schedule::{Entry, Schedule},
    Rules,
};

const KEYS: [u16; 6] = [0x1070, 0x1071, 0x1072, 0x1080, 0x1081, 0x1082];

#[path = "schedules/signed.rs"]
mod signed;

fn rules(profile: Profile) -> Rules {
    let s = profile.calendar();
    let r = s.rules_at(u64::MAX).unwrap();
    assert!(actions::active(r));
    r.clone()
}

#[test]
fn only_the_two_complete_calendars_open_the_keys_and_only_at_the_first_eligible_slot() {
    let old = actions::calendar(&actions::clock_genesis());
    let rows = old.entries();
    let base = rows.last().unwrap();
    let at = base.activation_slot;
    let standard = old.rules_at(at).unwrap();
    assert!(KEYS.into_iter().all(|key| standard.param(key).is_none() && !standard.registered().contains(&key)));
    let mut seen = vec![base.leaf()];
    for (profile, cap) in [(Profile::Launch, [8, 8, 32, 8, 16, 16]), (Profile::Restricted, [1, 1, 0, 1, 1, 1])] {
        let schedule = profile.calendar();
        let last = schedule.entries().last().unwrap();
        assert_eq!(&schedule.entries()[..rows.len() - 1], &rows[..rows.len() - 1]);
        assert_eq!(schedule.rules_at(at - 1), old.rules_at(at - 1));
        for row in &rows[..rows.len() - 1] {
            let prior = schedule.rules_at(row.activation_slot).unwrap();
            assert_eq!(Some(prior), old.rules_at(row.activation_slot));
            assert!(KEYS.into_iter().all(|k| prior.param(k).is_none()));
        }
        assert!(!seen.contains(&last.leaf()));
        seen.push(last.leaf());
        assert!(!Schedule::new(schedule.entries().to_vec(), actions::NET).check().is_empty());
        let current = rules(profile);
        assert_eq!(schedule.rules_at(at), Some(&current));
        assert_eq!(current.registered().len(), standard.registered().len() + 6);
        assert_eq!(current.params().len(), standard.params().len() + 6);
        assert_eq!(last.params_hash, params::params_hash(&last.params));
        for (k, v) in standard.params() {
            assert_eq!(current.param(k), Some(v));
        }
        for (k, n) in KEYS.into_iter().zip(cap) {
            assert_eq!(current.param(k), Some(vec![n]));
            assert!(last.params.contains(&(k, vec![n])));
            let mut r = current.clone();
            for (raw, wrong) in [
                (vec![], ParamError::Short(k)),
                (vec![n, n], ParamError::Trailing(k)),
                (vec![n ^ 1], ParamError::BadValue(k)),
            ] {
                assert_eq!(r.apply_params(&[(k, raw)]), Err(wrong));
                assert_eq!(r, current);
            }
            r.apply_params(&[(k, vec![n])]).unwrap();
            assert_eq!(r, current);
        }
        for k in (0x1073..=0x107f).chain(0x1083..=0x10af) {
            assert!(!current.registered().contains(&k));
            assert_eq!(current.param(k), None);
        }
        println!("NFT_LIMITS|{profile:?}|{at}|{}|{cap:?}", hex(&last.leaf()));
    }
    let restricted = rules(Profile::Restricted);
    assert_eq!(limits::field_reserve(standard), 13_000);
    assert_eq!(limits::field_reserve(&restricted), 6_000);
    assert_eq!(limits::field_reserve(&rules(Profile::Launch)), 13_000);
    // A trial marker does not authorize an unrelated set of rules.
    let mut changed = restricted.clone();
    changed.max_tx_bytes -= 1;
    assert!(!actions::active(&changed));
}

#[test]
fn partial_mixed_or_later_rows_cannot_change_old_drafts_or_pending_recoveries() {
    let initial = Profile::Launch.calendar();
    let before = initial.entries();
    let at = before.len() - 1;
    let old = initial.rules_at(u64::MAX).unwrap();
    let rejected = |mut rows: Vec<Entry>| {
        for r in &mut rows {
            r.params_hash = params::params_hash(&r.params);
        }
        assert!(!Schedule::action_clock(rows).check().is_empty());
    };
    for key in KEYS {
        let mut missing = before.to_vec();
        missing[at].params.retain(|(k, _)| *k != key);
        rejected(missing);
        let mut wrong = before.to_vec();
        wrong[at].params.iter_mut().find(|(k, _)| *k == key).unwrap().1 = vec![255];
        rejected(wrong);
    }
    let mut mixed = before.to_vec();
    mixed[at].params.push((params::AUDIT_REF_MAX, vec![1]));
    mixed[at].params.sort_by_key(|p| p.0);
    rejected(mixed);
    let mut early = before.to_vec();
    early[at - 1].params.push((KEYS[0], vec![8]));
    early[at - 1].params.sort_by_key(|p| p.0);
    rejected(early);
    let mut later = before.to_vec();
    let last = &before[at];
    later.push(Entry::new(
        last.rule_version,
        KEYS.into_iter().zip([1, 1, 0, 1, 1, 1]).map(|(k, v)| (k, vec![v])).collect(),
        last.activation_slot + DAY / u64::from(old.slot_ms),
        last.activation_time_ms + DAY,
    ));
    rejected(later);
    assert_eq!(old, &rules(Profile::Launch));
}
