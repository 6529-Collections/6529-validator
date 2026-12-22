//! 0.28.0: the days an older release computed under another TDH rule than
//! the one in force for them.
//!
//! From the identity switch's day C on, TDH groups wallets by the switch
//! (P26 §6.0, tdh-v1.5), not NFTDelegation's events. A release whose
//! schedule had no switch (0.27.x running through day C 00:00) computed day
//! C under tdh-v1.4 and stored it as its own: the cycle's record and state,
//! its weights (which weigh cycle C + 1), and the chain's own day (chain
//! node's `OwnDays`). Once updated, nothing computed those days again: the
//! stale cycle C went on weighing C + 1 ("certificates ... say their
//! weights come from another root of cycle C").
//!
//! At start, before the node opens its store ([`set_aside_cycles`], called
//! by `validator run` with the switch's first tdh-v1.5 day), each stored
//! cycle from that day on whose header carries another rule is set aside:
//! its record copied to `cycles/<day>.old-rule`, its weights moved to
//! `weights/<day>.old-rule`, both kept. A fresh record takes its place,
//! CLOSED, which the driver computes first, in order, with the switch's
//! consolidation source: its weights then weigh the next cycle, and its day
//! goes to the chain's days as any computed day does.
//!
//! No key signs such a day twice: a key that signed the first result keeps
//! that outcome (its signer record holds that vote, and the signer allows
//! one per cycle), so the new computation is never offered to it, and once
//! computed the day shows signed, as it did; the keys the signer refused,
//! the comparison's, and a comparison that went out stay as they were. A key that hadn't signed may sign the new result
//! while the window is open, as on any day. The day's network objects
//! (votes, certificates, reports) stay where they are.
//!
//! The order is safe against a crash: the record copied, the weights
//! moved, then the fresh record written over it. A second start finds a
//! fresh record (no header, or the rule in force) and does nothing.

use node_api::hex::{h32, parse32};
use node_api::sm::cycle;
use node_api::status::{CycleRecord, Outcome};
use node_api::{PortError, Store, B32};

use crate::core::CycleMem;

/// The name a cycle's files are set aside under: `<day>.old-rule`, as the
/// chain's own days are (`chain_node::engine::daily::days::OLD_RULE`).
pub const OLD_RULE: &str = chain_node::engine::daily::days::OLD_RULE;

/// The rule id of a tdh-v1.5 day (P26 §6.0, §10), under the registry both
/// TDH programs compute with.
pub fn rule_v15() -> B32 {
    commit::tdh::rule_id(
        tdh_core::consolidation::RULE_VERSION_1_5,
        &tdh_core::registry::Registry::v1_0().registry_hash(),
    )
}

/// Sets aside every stored cycle from day `from` on whose header carries
/// another TDH rule than `rule` (the module doc), and puts a fresh CLOSED
/// record in its place, written at `now`: one line in the log for each.
/// A record that doesn't read is left to the node's start, which works such
/// a day out again; its weights are set aside with it. A copy kept earlier
/// with other bytes keeps its place ([`Store::set_aside_cycle`]). Gives the
/// days set aside.
///
/// # Errors
///
/// The store's listing of its cycles.
pub fn set_aside_cycles(store: &dyn Store, from: u32, rule: &B32, now: u64) -> Result<Vec<u32>, PortError> {
    let mut aside = Vec::new();
    for day in store.cycle_days()?.into_iter().filter(|d| *d >= from) {
        let (record, state) = match store.cycle_with_state(day) {
            Ok(Some(x)) => x,
            Ok(None) => continue,
            // A record that doesn't read: the node's start works the day
            // out again, and its weights, of whatever rule, weigh nothing
            // meanwhile.
            Err(e) => {
                if let Err(moved) = store.set_aside_cycle(day, OLD_RULE) {
                    tracing::warn!(cycle = day, "cycle {day}: its record doesn't read ({e}), nor set aside ({moved})");
                }
                continue;
            }
        };
        let Some(carried) = record.header.as_ref().and_then(|h| parse32(&h.tdh_rule_id).ok()) else { continue };
        if carried == *rule {
            continue;
        }
        match set_aside(store, &record, state, now) {
            Ok(()) => {
                tracing::warn!(
                    cycle = day,
                    "cycle {day}: computed under TDH rule {}, not {}, the rule in force from the identity switch's \
                     day on (tdh-v1.5); a release before the switch computed it, so its record and weights are set \
                     aside as {day}.{OLD_RULE} and the day is computed again",
                    h32(&carried),
                    h32(rule)
                );
                aside.push(day);
            }
            Err(e) => tracing::warn!(
                cycle = day,
                "cycle {day}: computed under another TDH rule than the one in force, and couldn't be set aside \
                 ({e}); the next start tries again"
            ),
        }
    }
    Ok(aside)
}

/// Sets `record`'s cycle aside and writes the fresh one in its place.
fn set_aside(
    store: &dyn Store,
    record: &CycleRecord,
    state: Option<serde_json::Value>,
    now: u64,
) -> Result<(), PortError> {
    let day = record.day;
    store.set_aside_cycle(day, OLD_RULE)?;
    let mut c = CycleMem::new_closed(day, now);
    // The keys that signed the first result keep that outcome: never
    // offered the new one, which their signer records would refuse.
    c.record.keys = record
        .keys
        .iter()
        .filter(|k| k.outcome == Outcome::Signed)
        .cloned()
        .map(|mut k| {
            k.in_certificate = false;
            k
        })
        .collect();
    match state.and_then(|v| serde_json::from_value::<cycle::Cycle>(v).ok()).filter(|s| s.day == day) {
        Some(old) => {
            c.sm.refused = old.refused;
            c.sm.unwaited = old.unwaited;
            c.sm.compare_sent = old.compare_sent;
        }
        // A record written before the state was: its comparison went out
        // if it holds one.
        None => c.sm.compare_sent = record.compare.is_some(),
    }
    crate::sm::shell::sync_view(&mut c, now);
    c.record.updated_unix = now;
    store.put_cycle_with_state(&c.record, &cycle::persist(&c.sm))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::FileStore;
    use node_api::status::{HeaderView, KeyOutcome};
    use node_api::types::{CycleHeader, CycleState, IdentityWeights};
    use std::collections::BTreeMap;

    fn temp(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("node-stale-rule-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn header(day: u32, rule: B32) -> CycleHeader {
        CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: rule,
            cutoff_number: 100,
            cutoff_hash: [1; 32],
            cutoff_timestamp: 5,
            wallet_root: [2; 32],
            wallet_count: 3,
            identity_count: 3,
            total_tdh: 9,
            token_root: [4; 32],
            token_count: 1,
        }
    }

    fn key(id: u8, outcome: Outcome) -> KeyOutcome {
        KeyOutcome {
            key_id: h32(&[id; 32]),
            outcome,
            reason: None,
            signed_unix: Some(7),
            published_unix: Some(8),
            grant_hash: Some(h32(&[9; 32])),
            in_certificate: true,
        }
    }

    /// Cycle `day` as an older release stored it: computed under `rule`,
    /// signed by key 1 (key 2 didn't), the signer having refused key 3, and
    /// its weights.
    fn stored(store: &FileStore, day: u32, rule: B32) {
        stored_as(store, day, rule, day as u8);
    }

    /// [`stored`] with root and weight basis `root`.
    fn stored_as(store: &FileStore, day: u32, rule: B32, root: u8) {
        let mut c = CycleMem::new_closed(day, 1);
        c.record.state = CycleState::Signed;
        c.record.header = Some(HeaderView::of(&header(day, rule)));
        c.record.cycle_root = Some(h32(&[root; 32]));
        c.record.keys = vec![key(1, Outcome::Signed), key(2, Outcome::NotSigned)];
        c.sm.root = c.record.cycle_root.clone();
        c.sm.refused.insert(h32(&[3; 32]));
        store.put_cycle_with_state(&c.record, &cycle::persist(&c.sm)).unwrap();
        let w = IdentityWeights {
            cycle_day: day,
            weight_basis: [root; 32],
            network_tdh: 9,
            identity_tdh: BTreeMap::from([([5; 32], 9)]),
            identity_wallets: BTreeMap::new(),
        };
        store.put_weights(&w).unwrap();
    }

    /// The days from C on under the old rule are set aside: the record
    /// copied byte for byte, the weights moved, a fresh CLOSED record in
    /// place, key 1's signed outcome and key 3's refusal carried. A day
    /// before C and a day under the rule in force stand. A second start
    /// does nothing.
    #[test]
    fn the_days_under_the_old_rule_are_set_aside_once() {
        let dir = temp("aside");
        let store = FileStore::open(&dir).unwrap();
        let (c, v14, v15) = (20_783, [0x14; 32], rule_v15());
        stored(&store, c - 1, v14);
        stored(&store, c, v14);
        stored(&store, c + 1, v15);
        let old = std::fs::read(dir.join("cycles").join(format!("{c}.json"))).unwrap();

        assert_eq!(set_aside_cycles(&store, c, &v15, 50).unwrap(), vec![c]);
        assert_eq!(std::fs::read(dir.join("cycles").join(format!("{c}.old-rule"))).unwrap(), old);
        assert!(dir.join("weights").join(format!("{c}.old-rule")).exists());
        assert_eq!(store.weights(c).unwrap(), None, "C + 1 isn't weighed by the old C");
        let (fresh, state) = store.cycle_with_state(c).unwrap().unwrap();
        assert_eq!(fresh.state, CycleState::Closed);
        assert_eq!(fresh.header, None);
        assert_eq!(fresh.cycle_root, None);
        assert_eq!(fresh.keys.len(), 1);
        assert_eq!((fresh.keys[0].key_id.clone(), fresh.keys[0].outcome), (h32(&[1; 32]), Outcome::Signed));
        let sm: cycle::Cycle = serde_json::from_value(state.unwrap()).unwrap();
        assert!(sm.refused.contains(&h32(&[3; 32])));
        assert_eq!(sm.root, None);
        // The day before C and the day under the rule in force stand.
        for d in [c - 1, c + 1] {
            assert!(store.cycle(d).unwrap().unwrap().header.is_some());
            assert!(store.weights(d).unwrap().is_some());
        }
        assert_eq!(store.cycle_days().unwrap(), vec![c - 1, c, c + 1]);

        // A second start: nothing more, the kept copy as it was.
        assert!(set_aside_cycles(&store, c, &v15, 60).unwrap().is_empty());
        assert_eq!(std::fs::read(dir.join("cycles").join(format!("{c}.old-rule"))).unwrap(), old);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// tdh-v1.5's rule id as P26 §10 gives it, pinned as node-compute's
    /// boundary test pins the dual run's header on a day of the switch (its
    /// `days_24_25_26_group_by_the_events_the_freeze_and_the_chain`): the
    /// rule this node computes a switch day under is the one it checks.
    #[test]
    fn the_rule_in_force_is_tdh_v1_5s() {
        assert_eq!(h32(&rule_v15()), "0xe8b260b3ed1fd294ecc40c35eca110a58aea19a60df896a7a0851c6b95805de5");
    }

    /// A day set aside again with other bytes (an older release run again
    /// since computed it anew) never takes the first copy's place: it is
    /// kept as `<day>.old-rule.1`, record and weights. The same bytes again
    /// (a start after a crash) are kept once. A record that doesn't read is
    /// left to the node's start, its weights set aside.
    #[test]
    fn a_copy_kept_earlier_keeps_its_place() {
        let dir = temp("clash");
        let store = FileStore::open(&dir).unwrap();
        let (c, v14, v15) = (20_783, [0x14; 32], rule_v15());
        let (cycles, weights) = (dir.join("cycles"), dir.join("weights"));
        let read = |p: std::path::PathBuf| std::fs::read(p).unwrap();
        stored_as(&store, c, v14, 1);
        let first = read(cycles.join(format!("{c}.json")));
        assert_eq!(set_aside_cycles(&store, c, &v15, 50).unwrap(), vec![c]);

        stored_as(&store, c, v14, 2);
        let second = read(cycles.join(format!("{c}.json")));
        let second_w = read(weights.join(format!("{c}.bin")));
        assert_eq!(set_aside_cycles(&store, c, &v15, 60).unwrap(), vec![c]);
        assert_eq!(read(cycles.join(format!("{c}.old-rule"))), first, "the first copy keeps its place");
        assert_eq!(read(cycles.join(format!("{c}.old-rule.1"))), second);
        assert_eq!(read(weights.join(format!("{c}.old-rule.1"))), second_w);

        std::fs::write(cycles.join(format!("{c}.json")), &second).unwrap();
        std::fs::write(weights.join(format!("{c}.bin")), &second_w).unwrap();
        assert_eq!(set_aside_cycles(&store, c, &v15, 70).unwrap(), vec![c]);
        assert!(!cycles.join(format!("{c}.old-rule.2")).exists(), "the same bytes are kept once");
        assert!(!weights.join(format!("{c}.old-rule.2")).exists());

        stored(&store, c + 1, v14);
        std::fs::write(cycles.join(format!("{}.json", c + 1)), b"not a record").unwrap();
        assert!(set_aside_cycles(&store, c + 1, &v15, 80).unwrap().is_empty());
        assert_eq!(store.weights(c + 1).unwrap(), None, "its weights weigh nothing until it is computed again");
        assert!(weights.join(format!("{}.old-rule", c + 1)).exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
