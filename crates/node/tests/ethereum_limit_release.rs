//! Check the same schedule through the release builder and the daily reader.
//! Dates are relative to the published prefix. This test writes no release.

use chain_node::release_schedule::{
    self as release, cut_faults, publish_by, publish_by_normal, Cut, Source, NORMAL_UPDATE_MS, NOTICE_MS,
};
use chain_tx::{
    ids::NETWORK_ID_CHAIN_1 as NET,
    rules::{DAY_MS, FIRST_CHAIN_SWITCH_RULE_VERSION},
    schedule::{decode_schedule_file, encode_schedule_file, node_schedule},
};
use node::eth_horizon::{eth_horizon, of_file};

const PREVIOUS: u64 = 1_799_971_200;
const NEXT: u64 = 1_800_974_423;

#[test]
fn the_january_4_cut_keeps_the_rule_20_ethereum_horizon() {
    let rows = decode_schedule_file(release::CARRIED).unwrap();
    let sched = node_schedule(&rows, &[], &rows[0], NET).unwrap();
    let cut = 1_799_020_800;
    for (second, slot, version) in [(cut - 1, 148_319, 20), (cut, 148_320, 21), (cut + 1, 148_320, 21)] {
        assert_eq!(sched.slot_at_ms(second * 1_000), Some(slot));
        assert_eq!(sched.rules_at(slot).unwrap().version, version);
        assert_eq!(eth_horizon(&sched, second), NEXT);
        assert_eq!(of_file(release::CARRIED, NET, second), NEXT);
    }
}

#[test]
fn release_and_node_read_the_same_ethereum_dates() {
    let src = include_str!("../../chain-node/release/schedule.json");
    let hashes = include_str!("../../chain-node/genesis/genesis.hashes");
    let mut base = Source::parse(src).unwrap();
    assert_eq!(base.network_id, NET);
    base.rows.truncate(19);
    let prior = decode_schedule_file(release::CARRIED).unwrap();
    let prior = &prior[..19];
    let previous = encode_schedule_file(prior).unwrap();
    assert_eq!(release::file(&base, prior).unwrap(), previous);
    let last = u32::try_from(prior[18].activation_time_ms / DAY_MS).unwrap();
    assert!(base.clone().set(19, last + 4).is_err());
    assert!(base.clone().set(FIRST_CHAIN_SWITCH_RULE_VERSION, last + 4).is_err());

    for day in [last + 4, last + 17] {
        let mut src = base.clone();
        src.set(20, day).unwrap();
        let text = src.text();
        assert_eq!(Source::parse(&text).unwrap(), src);
        let full = release::file(&src, prior).unwrap();
        let rows = decode_schedule_file(&full).unwrap();
        assert_eq!(rows.len(), 20);
        assert_eq!(prior, &rows[..19]);
        let at = u64::from(day) * DAY_MS;
        let deadline = at - NOTICE_MS;
        assert_eq!(publish_by(&rows, 19, NET), Some(deadline));
        assert_eq!(publish_by_normal(&rows, 19, NET), Some(at - NORMAL_UPDATE_MS));
        let cut = Cut { source: &text, file: &full, previous: &previous, hashes, published_ms: deadline };
        assert_eq!(cut_faults(&cut), Vec::<String>::new());
        let late = Cut { published_ms: deadline + 1, ..cut };
        assert_eq!(cut_faults(&late).len(), 1);
        let stale = Cut { file: &previous, ..cut };
        assert!(!cut_faults(&stale).is_empty());

        let sched = node_schedule(&rows, &[], &prior[0], NET).unwrap();
        let start = at / 1_000;
        for (second, expected) in [
            (start - 1, PREVIOUS),
            (start, NEXT),
            (start + 1, NEXT),
            (PREVIOUS, NEXT),
            (NEXT - 1, NEXT),
            (NEXT, NEXT),
            (start - 1, PREVIOUS),
        ] {
            assert_eq!(of_file(&previous, NET, second), PREVIOUS);
            assert_eq!(of_file(&full, NET, second), expected);
            assert_eq!(eth_horizon(&sched, second), expected);
        }
    }
}
