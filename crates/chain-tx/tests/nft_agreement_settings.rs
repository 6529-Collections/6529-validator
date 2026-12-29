//! NF5.13 and D281. Append the agreement limits in memory to the
//! first nineteen entries, leaving the release calendar alone.
use chain_tx::{
    ids::NETWORK_ID_CHAIN_1 as NET,
    params::{encode_params, key_name_type, nft_agreement_entry, params_hash, Ce, ParamError, KEYS_NFT_AGREEMENTS},
    rules::{Rules, DAY_MS, HOUR_MS},
    schedule::{decode_schedule_file, encode_schedule_file, rule_entry, Entry, Schedule},
};

const OPENING: [(u16, &str, u64); 5] = [
    (0x1052, "maxLienMs", 31_536_000_000),
    (0x1053, "lienOfferMs", 2_592_000_000),
    (0x1054, "minRefiMs", 86_400_000),
    (0x1055, "maxRefiMs", 2_592_000_000),
    (0x1056, "approvalLifeMs", 2_592_000_000),
];

fn limits(r: &Rules) -> [u64; 5] {
    [r.max_lien_ms, r.lien_offer_ms, r.min_refi_ms, r.max_refi_ms, r.approval_life_ms]
}

fn trial() -> Vec<Entry> {
    let mut rows = decode_schedule_file(include_bytes!("../../chain-node/release/schedule.bin")).unwrap();
    rows.truncate(19);
    let day = u32::try_from(rows[18].activation_time_ms / DAY_MS).unwrap() + 4;
    rows.push(rule_entry(&Schedule::new(rows.clone(), NET), 20, Some(day)).unwrap());
    rows
}

fn checked(rows: &[Entry]) -> Schedule {
    let file = encode_schedule_file(rows).unwrap();
    let calendar = Schedule::new(decode_schedule_file(&file).unwrap(), NET);
    assert_eq!(calendar.check(), Vec::<String>::new());
    calendar
}

#[test]
fn five_eight_byte_limits_start_together_on_the_first_chain() {
    let rows = trial();
    let calendar = checked(&rows);
    for e in &rows[..19] {
        let old = calendar.rules_at(e.activation_slot).unwrap();
        assert!(!old.nft_agreement_settings());
        assert_eq!(limits(old), [0; 5]);
        assert!(KEYS_NFT_AGREEMENTS.iter().all(|&k| !old.holds_key(k)));
    }
    let at = rows[19].activation_slot;
    assert!(!calendar.rules_at(at - 1).unwrap().nft_agreement_settings());
    let new = calendar.rules_at(at).unwrap();
    assert!(new.nft_agreement_settings());
    assert_eq!(limits(new), OPENING.map(|p| p.2));
    assert_eq!(KEYS_NFT_AGREEMENTS, OPENING.map(|p| p.0));
    let mut ce = vec![0x41, 0x10, 0, 1, 0, 0, 0, 5];
    for (k, name, ms) in OPENING {
        assert_eq!(key_name_type(k), Some((name.to_owned(), Ce::U64)));
        assert!(new.holds_key(k));
        assert_eq!(new.param(k), Some(ms.to_be_bytes().to_vec()));
        ce.extend(k.to_be_bytes());
        ce.extend(8u32.to_be_bytes());
        ce.extend(ms.to_be_bytes());
    }
    assert_eq!(encode_params(&nft_agreement_entry()), ce);
    let mut foreign = new.clone();
    foreign.network_id = [7; 32];
    assert!(!foreign.nft_agreement_settings());
}

#[test]
fn the_opening_needs_each_limit_and_a_bad_width_does_not_partly_apply() {
    let rows = trial();
    let s = checked(&rows);
    let at = rows[19].activation_slot;
    let mut prior = s.rules_at(at - 1).unwrap().clone();
    let original = s.rules_at(at).unwrap();
    let mut rules = original.clone();
    for (key, value) in nft_agreement_entry() {
        assert_eq!(prior.apply_params(&[(key, value)]), Err(ParamError::NotRegistered(key)));
        let mut missing = rows.clone();
        let e = &mut missing[19];
        e.params.retain(|p| p.0 != key);
        e.params_hash = params_hash(&e.params);
        assert_eq!(Schedule::new(missing, NET).check(), ["entry 19: 1 registered keys without a value"]);
        for (n, error) in [(7, ParamError::Short(key)), (9, ParamError::Trailing(key))] {
            let changes = [(0x0b6d, vec![0]), (key, vec![1; n])];
            assert_eq!(rules.apply_params(&changes), Err(error));
            assert_eq!(&rules, original);
        }
    }
}

fn next_day(rows: &[Entry]) -> (u64, u64) {
    let prior = rows.last().unwrap();
    let slot_ms = u64::from(Schedule::new(rows.to_vec(), NET).rules_at(prior.activation_slot).unwrap().slot_ms);
    (prior.activation_slot + DAY_MS / slot_ms, prior.activation_time_ms + DAY_MS)
}

const LOW: [u64; 5] = [HOUR_MS, HOUR_MS, HOUR_MS, HOUR_MS, DAY_MS];
const HIGH: [u64; 5] = [3650 * DAY_MS, 365 * DAY_MS, 365 * DAY_MS, 365 * DAY_MS, 365 * DAY_MS];

#[test]
fn the_bounds_include_both_ends_and_equal_refinancing_limits() {
    let mut rows = trial();
    let mut previous = OPENING.map(|p| p.2);
    for values in [LOW, HIGH, LOW.map(|v| v + 1)] {
        let params = std::iter::zip(KEYS_NFT_AGREEMENTS, values).map(|(k, v)| (k, v.to_be_bytes().to_vec())).collect();
        let (at, ms) = next_day(&rows);
        rows.push(Entry::new(20, params, at, ms));
        let s = checked(&rows);
        assert_eq!(limits(s.rules_at(at - 1).unwrap()), previous);
        let current = s.rules_at(at).unwrap();
        assert_eq!(limits(current), values);
        for (k, v) in &rows.last().unwrap().params {
            assert_eq!(current.param(*k).as_ref(), Some(v));
        }
        previous = values;
    }
    let (at, ms) = next_day(&rows);
    rows.push(Entry::new(20, vec![(0x1055, DAY_MS.to_be_bytes().to_vec())], at, ms));
    let s = checked(&rows);
    assert_eq!(limits(s.rules_at(at - 1).unwrap()), previous);
    previous[3] = DAY_MS;
    assert_eq!(limits(s.rules_at(at).unwrap()), previous);
}

#[test]
fn the_opening_and_later_sparse_changes_enforce_every_bound() {
    let rows = trial();
    let mut changes = Vec::new();
    for (i, (k, name, _)) in OPENING.into_iter().enumerate() {
        changes.extend([(k, name, LOW[i] - 1), (k, name, HIGH[i] + 1)]);
    }
    // Each new limit separately fits its range but crosses its inherited partner.
    changes.extend([
        (0x1054, "minRefiMs at most maxRefiMs", 30 * DAY_MS + 1),
        (0x1055, "minRefiMs at most maxRefiMs", DAY_MS - 1),
    ]);
    let (slot, time) = next_day(&rows);
    for (key, name, ms) in changes {
        let value = ms.to_be_bytes().to_vec();
        let mut opening = rows.clone();
        let first = &mut opening[19];
        first.params.iter_mut().find(|p| p.0 == key).unwrap().1 = value.clone();
        first.params_hash = params_hash(&first.params);
        let mut later = rows.clone();
        later.push(Entry::new(20, vec![(key, value)], slot, time));
        for invalid in [opening, later] {
            let errors = Schedule::new(invalid, NET).check();
            assert!(errors.iter().any(|e| e.contains(name)), "0x{key:04x} = {ms}, expected {name} in {errors:?}");
        }
    }
}

#[cfg(feature = "test-clock")]
#[test]
fn prior_action_clocks_reject_the_agreement_keys() {
    use chain_tx::{actions, actions::nft_limits::Profile};
    for calendar in [
        actions::calendar(&actions::clock_genesis()),
        actions::store_calendar(),
        actions::model_panel::calendar(),
        actions::gateway::calendar(),
        Profile::Launch.calendar(),
        Profile::Restricted.calendar(),
    ] {
        assert_eq!(calendar.check(), Vec::<String>::new());
        let old = calendar.rules_at(u64::MAX).unwrap();
        assert!(actions::active(old));
        assert!(!old.nft_agreement_settings());
        assert_eq!(limits(old), [0; 5]);
        assert!(KEYS_NFT_AGREEMENTS.iter().all(|&k| !old.holds_key(k)));
        let mut rows = calendar.entries().to_vec();
        let row = rows.last_mut().unwrap();
        row.params.extend(nft_agreement_entry());
        row.params.sort_unstable_by_key(|p| p.0);
        row.params_hash = params_hash(&row.params);
        let mixed = Schedule::action_clock(rows);
        assert!(!mixed.check().is_empty());
        assert!(!mixed.rules_at(u64::MAX).is_some_and(|r| r.nft_agreement_settings()));
    }
}
