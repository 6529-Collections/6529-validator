#![cfg(feature = "test-clock")]
use chain_tx::{actions, Rules};

#[test]
fn store_fixture_starts_closed_and_has_distinct_schedule_commitments() {
    let normal = actions::calendar(&Rules::v1(actions::NET));
    let own = actions::store_calendar();
    let slot = own.entries().last().unwrap().activation_slot;
    assert_eq!(normal.entries().len(), own.entries().len());
    for (before, after) in normal.entries().iter().zip(own.entries()) {
        let s = after.activation_slot;
        assert_eq!(before.activation_slot, s);
        // Later schedule entries hold deltas. Their activated prefixes
        // still include the different genesis row.
        assert_eq!(before != after, s == 0);
        assert_ne!(normal.activated(s), own.activated(s));
        assert!(!actions::store_profile(normal.rules_at(s).unwrap()));
        assert_eq!(actions::store_profile(own.rules_at(s).unwrap()), s == slot);
    }
    let mut changed = own.rules_at(slot).unwrap().clone();
    changed.section_caps[usize::from(actions::STORE_TRIAL_SECTION - 1)].max_bytes += 1;
    assert!(!actions::store_profile(&changed));
}
