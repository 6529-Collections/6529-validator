//! The handle change uses the existing identity clock. Prove the exact
//! boundary on the old and new files, including a missed opening slot.

use chain_node::release_schedule as rs;
use chain_node::sync::rules::{first_unrun, judge, Ignored, Start};
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{check_cut, check_list_entry, decode_schedule_file, encode_schedule_file, node_schedule};
use chain_tx::schedule::{rule_entry, Entry};
use chain_tx::{actions, versions};
use sha2::{Digest, Sha256};

const PRIOR: &[u8] = include_bytes!("../release/schedule.prev.bin");
const DAY: u32 = 20_822;
const START: u64 = 1_799_020_800_000;
const SLOT: u64 = 148_320;

#[test]
fn only_four_handle_values_change() {
    assert_eq!(START, u64::from(DAY) * DAY_MS);
    let rows = decode_schedule_file(rs::CARRIED).unwrap();
    assert_eq!(rows.len(), 21);
    assert_eq!(encode_schedule_file(&rows[..20]).unwrap(), PRIOR);
    assert_eq!(
        format!("{:x}", Sha256::digest(PRIOR)),
        "858949779b6252fdbfa903991c2f154e9be2dcc4ce1f51585a5ce4c35c178a0c"
    );
    let old = node_schedule(&rows[..20], &[], &rows[0], NET).unwrap();
    let delta = vec![
        (0x065d, 0_u64.to_be_bytes().to_vec()),
        (0x065e, 604_800_000_u64.to_be_bytes().to_vec()),
        (0x065f, 0_u16.to_be_bytes().to_vec()),
        (0x0696, 6_u16.to_be_bytes().to_vec()),
    ];
    assert_eq!(rows[20], Entry::new(21, delta, SLOT, START));
    assert_eq!(rule_entry(&old, 21, Some(DAY)).unwrap(), rows[20]);
    assert_eq!(rs::CARRIED.len(), 7811);
    assert_eq!(
        format!("{:x}", Sha256::digest(rs::CARRIED)),
        "a8145c9e33cda64119d964ed7df18a00bcb3d6837a447a4892eaefe4a5371790"
    );
    assert!(check_cut(rs::CARRIED, Some(PRIOR), &rows[0], NET).is_empty());
    let clock = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    for row in old.entries() {
        assert_eq!(clock.rules_at(row.activation_slot), old.rules_at(row.activation_slot));
        assert_eq!(clock.activated(row.activation_slot), old.activated(row.activation_slot));
    }
    let before = clock.rules_at(SLOT - 1).unwrap();
    assert_eq!(old.rules_at(SLOT - 1), Some(before));
    assert_eq!((before.version, before.registered().len()), (20, 310));
    assert!(!before.level_handles());
    assert_eq!((before.handle_min_tdh, before.handle_season_days), (1_000, 30));
    assert_eq!(before.handle_claim_wait_ms, 30 * DAY_MS);
    let mut expected = before.clone();
    expected.version = 21;
    expected.handle_min_tdh = 0;
    expected.handle_season_days = 0;
    expected.handle_claim_wait_ms = 7 * DAY_MS;
    expected.handle_min_level = 6;
    for slot in [SLOT, SLOT + 1] {
        let at = clock.rules_at(slot).unwrap();
        assert_eq!(at, &expected);
        assert!(at.handle_limits() && at.level_handles());
        assert_eq!(at.registered().len(), 311);
        assert_eq!(at.handle_cooldown_ms, 30 * DAY_MS);
        assert!(actions::active(at) && versions::allows_outbound(at.version));
        assert_eq!(at.actions_since_ms, rows[19].activation_time_ms);
        assert!(at.ops.iter().all(|&(op, form)| at.accepts_op(op, form) == before.accepts_op(op, form)));
    }
    assert_eq!(clock.rules_at(SLOT - 1), Some(before));
}

#[test]
fn a_node_without_the_raise_stops_at_the_same_slot() {
    let rows = decode_schedule_file(rs::CARRIED).unwrap();
    let old = node_schedule(&rows[..20], &[], &rows[0], NET).unwrap();
    let new = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    for clock in [&old, &new] {
        assert_eq!(clock.slot_at_ms(START - 1), Some(SLOT - 1));
        assert_eq!(clock.slot_at_ms(START), Some(SLOT));
        assert_eq!(clock.slot_start_ms(SLOT + 1), Some(START + 30_000));
    }
    let expected = Start { day: DAY, slot: SLOT, rule_version: 21 };
    let known = [(21, DAY), (19, 20_809), (20, 20_817), (21, DAY)];
    assert_eq!(judge(&old, 21, DAY), Ok(expected));
    assert_eq!(judge(&new, 21, DAY), Err(Ignored::Runs));
    assert_eq!(first_unrun(&old, &known), Some(expected));
    assert_eq!(first_unrun(&new, &known), None);
    assert_eq!(rs::publish_by_normal(&rows, 20, NET), Some(START - 765 * 60_000));
    assert_eq!(rs::publish_by(&rows, 20, NET), Some(START - 6 * 3_600_000));
}

#[test]
fn the_level_requires_a_complete_entry_and_a_list_cannot_set_it() {
    let mut rows = decode_schedule_file(rs::CARRIED).unwrap();
    let delta = rows[20].params.clone();
    rows[20] = Entry::new(21, delta[..3].to_vec(), SLOT, START);
    let file = encode_schedule_file(&rows).unwrap();
    assert_eq!(check_cut(&file, Some(PRIOR), &rows[0], NET), ["entry 20: 1 registered keys without a value"]);
    assert!(node_schedule(&rows, &[], &rows[0], NET).is_err());
    let mut narrow = delta.clone();
    narrow[3].1 = vec![6];
    rows[20] = Entry::new(21, narrow, SLOT, START);
    assert!(node_schedule(&rows, &[], &rows[0], NET).is_err());
    rows[20] = Entry::new(21, delta.clone(), SLOT, START);
    let time = START + 3 * DAY_MS;
    let slot = SLOT + 3 * 2_880;
    for (key, mut value) in delta {
        *value.last_mut().unwrap() ^= 1;
        let entry = Entry::new(21, vec![(key, value)], slot, time);
        let faults = check_list_entry(&rows, &[], &entry, START, START, NET);
        assert_eq!(faults, [format!("key 0x{key:04X} is a rule, not a value")]);
    }
}
