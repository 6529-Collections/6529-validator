//! The keys whose points a node keeps (CHAIN-SPEC 8.1, 8.3, 8.5 at
//! the reference), and the sync that holds a node's store to them
//! after each new head (`Bls`'s doc). Node-side bookkeeping, outside every
//! budget: no block reads it, and it writes nothing to state.
//!
//! A point is kept while its key is on a roster of days D - w - 1 to D, D
//! the day of the latest fix and w the largest faultWindowDays in force
//! over those days, or is a live ForeignKey's:
//! - FAULTS' check 5 sums each vote's keys from its own day's roster, any
//!   day from p - faultWindowDays to the block's day p (8.5);
//! - VOTES reads days p - 1 and p (8.3), and the next day's roster is
//!   kept from the first sync after its fix;
//! - a ForeignKey only makes an aggregate verifiable while the record
//!   lives (8.5).
//!
//! A roster a pending class-S raise holds past those days (8.1's deletion
//! stops at its day) keeps no point: a raise unit verifies no signature.
//! After a lowering of faultWindowDays the state holds the old value's
//! rosters until the next fix; the largest w over the window covers them.

use std::collections::BTreeSet;
use std::ops::RangeInclusive;

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateView;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::Schedule;

use super::{staged, RosterLists};
use crate::error::ExecError;
use crate::typed::{self, StagedAt, StagedScan};

/// The days whose rosters keep their points at the fix of day `day`:
/// `day - w - 1` to `day`, `w` the largest `fault_window_days(d)` over
/// them (each day's faultWindowDays in force, from the rule schedule). A
/// later window's larger value widens it, so it is taken to a fixed point,
/// which `fault_window_days`' bound ends.
pub fn kept_days(day: u32, fault_window_days: impl Fn(u32) -> u16) -> RangeInclusive<u32> {
    let mut w = fault_window_days(day);
    loop {
        let first = day.saturating_sub(u32::from(w)).saturating_sub(1);
        let most = (first..=day).map(&fault_window_days).max().unwrap_or(w);
        if most <= w {
            return first..=day;
        }
        w = most;
    }
}

/// The keys whose points a node keeps after the fix of day `day`, at the
/// block's `slot` (the module's predicate): those of each roster of
/// `kept_days` whose Roster record the state holds, read from the node's
/// lists (`rosters`), and each ForeignKey live at `slot`, by StagedAt from
/// its oldest entry.
pub fn kept_keys<V: StateView + ?Sized>(
    view: &V,
    rosters: &dyn RosterLists,
    day: u32,
    fault_window_days: impl Fn(u32) -> u16,
    slot: u64,
) -> Result<BTreeSet<[u8; 48]>, ExecError> {
    let mut out = BTreeSet::new();
    for d in kept_days(day, fault_window_days) {
        if !records::exists(view, &keys::roster(d))? {
            continue;
        }
        for i in 0..rosters.len(d)? {
            out.insert(rosters.entry(d, i)?.pubkey);
        }
    }
    let sc: StagedScan = typed::get(view, &keys::staged_scan())?;
    for seq in sc.oldest..sc.next {
        let at: StagedAt = typed::get_present(view, &keys::staged_at(seq), "a StagedAt entry between oldest and next")?;
        if at.what != StagedAt::FOREIGN_KEY {
            continue;
        }
        if let Some(r) = staged::foreign_key(view, &at.id, slot)? {
            out.insert(r.pubkey.0);
        }
    }
    Ok(out)
}

/// A node's store of kept points, as `keys::bls::KeyPoints` is (the node
/// wraps it): what `sync` reads and changes. Execution holds no points.
pub trait Store {
    /// Whether `key`'s point is kept.
    fn holds(&self, key: &[u8; 48]) -> bool;
    /// Keeps only the points whose keys `keep` is true for.
    fn retain(&mut self, keep: &dyn Fn(&[u8; 48]) -> bool);
    /// Decodes `key` and keeps its point; false when the store is full or
    /// the bytes are no valid key, and nothing is kept.
    fn keep(&mut self, key: &[u8; 48]) -> bool;
    /// Raises the store's bound to at least `max` points, and never lowers
    /// it (`KeyPoints::raise_max`).
    fn reserve(&mut self, max: usize);
}

/// What a sync did: the head's keys the store holds after it, those it
/// decoded and kept now, and those it could not keep (a full store, or a
/// key that does not decode, which no fix or kind-3 item lets in).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Synced {
    pub held: usize,
    pub added: usize,
    pub declined: usize,
}

/// Holds `points` to the head's set, `kept_keys` over the head's
/// post-state `view` (its latest fix's day `day`, the schedule's
/// faultWindowDays by day, its slot `slot`): first drops every point the
/// set does not name, then decodes and keeps each key of the set the store
/// lacks. Run when the node loads (a start, a restart, a state sync) and
/// after each new head, never because a block merely executed (`Bls`'s
/// doc), it leaves the store holding exactly the set, so within
/// `KeyPoints::bound` whatever executed, and it keeps again every point a
/// restart lost or a full store declined. A store that keeps before it
/// drops would need room for both.
///
/// **Its cost.** Each sync rebuilds the head's whole set. At the bound
/// that is about 50,000 state reads: the window's 7 Roster records, the
/// StagedScan, and for each of up to 24,576 live keys a StagedAt entry and
/// its ForeignKey, about 24,600 of each. It also reads up to 96,572
/// entries from the 7 roster lists and builds a set of about 121,000 keys
/// to hold the store against. A usual head has a handful of ForeignKeys.
/// It is node work outside every block: run it beside block processing,
/// off its path, since a check that finds no kept point decodes at its
/// price meanwhile and no verdict waits for it. A sync that moves only
/// what a head changed (a fix's roster in, the leaving day's out, a
/// block's new and expired ForeignKeys) is outside this implementation.
pub fn sync<V: StateView + ?Sized, S: Store + ?Sized>(
    points: &mut S,
    view: &V,
    rosters: &dyn RosterLists,
    day: u32,
    fault_window_days: impl Fn(u32) -> u16,
    slot: u64,
) -> Result<Synced, ExecError> {
    let want = kept_keys(view, rosters, day, fault_window_days, slot)?;
    points.retain(&|k| want.contains(k));
    let mut out = Synced::default();
    for k in &want {
        if points.holds(k) {
            out.held += 1;
        } else if points.keep(k) {
            out.held += 1;
            out.added += 1;
        } else {
            out.declined += 1;
        }
    }
    Ok(out)
}

/// `sync` for the head at `slot` under `sched`: its latest fix's day, the
/// next day when the head's state holds that day's Roster record and the
/// slot's day otherwise (`fixed_day`), and each day's faultWindowDays the
/// largest of the rule sets in force during it (`fault_window_days`).
/// First it raises the store's bound to the most the head's set can hold
/// (`most_points`), so an entry that raises maxRosterKeys or
/// faultWindowDays needs nothing more from the node. It costs what `sync`
/// does, about 50,000 state reads and a set of about 121,000 keys at the
/// bound, so the node runs it off the block path as `sync`'s doc says.
pub fn sync_head<V: StateView + ?Sized, S: Store + ?Sized>(
    points: &mut S,
    view: &V,
    rosters: &dyn RosterLists,
    sched: &Schedule,
    slot: u64,
) -> Result<Synced, ExecError> {
    let day = fixed_day(view, sched, slot)?;
    points.reserve(most_points(sched, day));
    sync(points, view, rosters, day, |d| fault_window_days(sched, d), slot)
}

/// The most points a head's set holds under `sched` with its latest fix
/// on day `day`: for each day of `kept_days`, a roster of the largest
/// maxRosterKeys in force over those days, and the most live ForeignKeys,
/// the largest `Rules::max_registrations` a block over those days for the
/// `LIFE_SLOTS` slots of their life. At the launch values it is
/// `keys::bls::KeyPoints::LAUNCH_MAX`, 121,148.
///
/// Assumption: two of 3.2's rules make this a bound, and a rule version
/// that relaxed either would break it with no test noticing (the network
/// draft A, the rules lines 39226-39228 and 39248-39251).
/// - An entry's `maxRosterKeys` is at least the entry before it's. The
///   oldest roster in the window was fixed under an earlier day's rules,
///   and the largest value over the window covers it only because the
///   value never falls.
/// - FAULTS' cap (`sectionCap.5`) is fixed in rule version 1 at 4 items
///   and 4,096 bytes, so `max_registrations` is the same in every block.
///   A ForeignKey's life of `LIFE_SLOTS` slots can span more days than
///   the window, and the window's largest `max_registrations` covers the
///   blocks of that whole life only because the cap never changes.
pub fn most_points(sched: &Schedule, day: u32) -> usize {
    let days = kept_days(day, |d| fault_window_days(sched, d));
    let rules: Vec<&Rules> = days.clone().flat_map(|d| during(sched, d)).collect();
    let keys = rules.iter().map(|r| usize::from(r.max_roster_keys)).max().unwrap_or(0);
    let regs = rules.iter().map(|r| r.max_registrations()).max().unwrap_or(0);
    let foreign = usize::try_from(regs.saturating_mul(staged::LIFE_SLOTS)).unwrap_or(usize::MAX);
    days.count().saturating_mul(keys).saturating_add(foreign)
}

/// The day of the latest fix the head at `slot` holds: the slot's day, or
/// the next when its Roster record is in `view` (the fix runs during the
/// day before).
pub fn fixed_day<V: StateView + ?Sized>(view: &V, sched: &Schedule, slot: u64) -> Result<u32, ExecError> {
    let day = sched
        .cycle_day(slot)
        .and_then(|d| u32::try_from(d).ok())
        .ok_or(ExecError::Invariant("a head slot outside the schedule"))?;
    let next = day.saturating_add(1);
    Ok(if records::exists(view, &keys::roster(next))? { next } else { day })
}

/// The largest faultWindowDays in force during day `day` under `sched`
/// (`during`); 0 for a day before the schedule.
pub fn fault_window_days(sched: &Schedule, day: u32) -> u16 {
    during(sched, day).iter().map(|r| r.fault_window_days).max().unwrap_or(0)
}

/// The rule sets in force during day `day` under `sched`: the one at the
/// day's start and each entry activated within it; none for a day before
/// the schedule.
fn during(sched: &Schedule, day: u32) -> Vec<&Rules> {
    let from = u64::from(day).saturating_mul(DAY_MS);
    let to = from.saturating_add(DAY_MS);
    let mut out: Vec<&Rules> = sched.slot_at_ms(from).and_then(|s| sched.rules_at(s)).into_iter().collect();
    out.extend(
        sched
            .entries()
            .iter()
            .enumerate()
            .filter(|(_, e)| (from..to).contains(&e.activation_time_ms))
            .filter_map(|(i, _)| sched.rules(i)),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::RosterEntry;
    use crate::typed::Roster;
    use chain_state::State;
    use std::collections::BTreeMap;

    struct Lists(BTreeMap<u32, Vec<RosterEntry>>);

    impl RosterLists for Lists {
        fn len(&self, day: u32) -> Result<u32, ExecError> {
            Ok(self.0.get(&day).map_or(0, |l| l.len() as u32))
        }
        fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
            self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
        }
    }

    fn pk(day: u32, i: u8) -> [u8; 48] {
        let mut k = [i; 48];
        k[..4].copy_from_slice(&day.to_be_bytes());
        k
    }

    /// Rosters of `days` held in state and lists, two keys each.
    fn world(days: &[u32]) -> (State, Lists) {
        let mut s = State::new();
        let mut lists = BTreeMap::new();
        for d in days {
            typed::put(&mut s, &keys::roster(*d), &Roster { keys: 2, w: 1, ..Roster::default() }).unwrap();
            let e = |i: u8| RosterEntry {
                key_id: [i; 32],
                pubkey: pk(*d, i),
                account: [1; 32],
                weight: 1,
                first: false,
                active: true,
            };
            lists.insert(*d, vec![e(1), e(2)]);
        }
        (s, Lists(lists))
    }

    /// The window at the launch faultWindowDays: D - 6 to D, seven days.
    /// A lowering at D leaves the old value's days in it; a raise widens
    /// it. Mutants: the window from D - w - 2 (a raise's roster kept), and
    /// faultWindowDays read at D alone.
    #[test]
    fn the_window() {
        assert_eq!(kept_days(100, |_| 5), 94..=100);
        assert_eq!(kept_days(3, |_| 5), 0..=3, "near genesis");
        // faultWindowDays 3 from day 99, 5 before: the days to 94.
        assert_eq!(kept_days(100, |d| if d >= 99 { 3 } else { 5 }), 94..=100);
        // 5 until 97, 8 on days 97 and 98, 5 again from 99.
        assert_eq!(kept_days(100, |d| if (97..=98).contains(&d) { 8 } else { 5 }), 91..=100);
    }

    /// The predicate's keys: the window's held rosters' and the live
    /// ForeignKeys', not a roster a pending raise holds before the window,
    /// not an expired ForeignKey's, not a window day whose roster the state
    /// no longer holds.
    #[test]
    fn the_kept_keys() {
        // Day 92's roster held by a pending raise; days 94 to 100 the
        // window; day 96's dropped.
        let (mut s, lists) = world(&[92, 94, 95, 97, 98, 99, 100]);
        records::remove(&mut s, &keys::roster(96)).unwrap();
        let (fk, old) = ([7u8; 48], [8u8; 48]);
        staged::put_foreign_key(&mut s, &[8; 32], &old, 10).unwrap();
        staged::put_foreign_key(&mut s, &[7; 32], &fk, 2_000).unwrap();
        let slot = 2_100;
        let got = kept_keys(&s, &lists, 100, |_| 5, slot).unwrap();
        let mut want: BTreeSet<[u8; 48]> =
            [94, 95, 97, 98, 99, 100].iter().flat_map(|d| [pk(*d, 1), pk(*d, 2)]).collect();
        want.insert(fk);
        assert_eq!(got, want);
        assert!(!got.contains(&pk(92, 1)), "a raise's roster keeps no point");
        assert!(!got.contains(&old), "an expired ForeignKey's");
        // Before the old key's life ends it is kept too.
        assert!(kept_keys(&s, &lists, 100, |_| 5, 20).unwrap().contains(&old));
    }

    /// A store as `sync` sees it, of at most `max` keys; `keep` takes any
    /// bytes but all-zero ones, which stand for a key that does not decode.
    struct Set {
        keys: BTreeSet<[u8; 48]>,
        max: usize,
    }

    impl Store for Set {
        fn holds(&self, key: &[u8; 48]) -> bool {
            self.keys.contains(key)
        }
        fn retain(&mut self, keep: &dyn Fn(&[u8; 48]) -> bool) {
            self.keys.retain(|k| keep(k));
        }
        fn keep(&mut self, key: &[u8; 48]) -> bool {
            if self.keys.len() >= self.max || *key == [0; 48] {
                return false;
            }
            self.keys.insert(*key)
        }
        fn reserve(&mut self, max: usize) {
            self.max = self.max.max(max);
        }
    }

    /// `keys::bls::KeyPoints` as a node wraps it for `sync`.
    struct Kept(::keys::bls::KeyPoints);

    impl Store for Kept {
        fn holds(&self, key: &[u8; 48]) -> bool {
            self.0.get(key).is_some()
        }
        fn retain(&mut self, keep: &dyn Fn(&[u8; 48]) -> bool) {
            self.0.retain(|k| keep(k));
        }
        fn keep(&mut self, key: &[u8; 48]) -> bool {
            self.0.keep_bytes(key) == Some(true)
        }
        fn reserve(&mut self, max: usize) {
            self.0.raise_max(max);
        }
    }

    /// A valid key, `tag` and `i` its seed.
    fn bls_key(tag: u32, i: u32) -> [u8; 48] {
        let ikm = [tag.to_be_bytes().as_slice(), &i.to_be_bytes(), &[0x5e; 24]].concat();
        ::keys::bls::SecretKey::from_ikm(&ikm).unwrap().public_key().to_bytes()
    }

    /// The bound without the node: `sync_head` reserves `most_points` from
    /// the schedule, the largest maxRosterKeys over the window's days, not
    /// the head's. An entry raises maxRosterKeys from 2 to 3 within the
    /// window, then another schedule lowers it from 3 to 2; the rosters
    /// fixed on either side keep their sizes. A store sized at the smaller
    /// value, as one the node never raised, takes the head's set through
    /// `sync_head` with nothing declined, where a plain `sync` declines. At the launch values
    /// `most_points` is `KeyPoints::LAUNCH_MAX`. Mutants: no reserve; the
    /// largest maxRosterKeys read at the head's day alone.
    #[test]
    fn sync_head_reserves_the_bound_from_the_schedule() {
        use ::keys::bls::KeyPoints;
        use chain_tx::rules::SectionCap;
        use chain_tx::schedule::Entry;
        let nid = [9; 32];
        let n0 = 20_000u32;
        let t0 = u64::from(n0) * DAY_MS;
        let v1 = Schedule::new(vec![Entry::new(1, Rules::v1(nid).params(), 0, t0)], nid);
        assert_eq!(most_points(&v1, n0 + 10), KeyPoints::LAUNCH_MAX, "the launch values");
        let rules = |keys: u16| {
            let mut r = Rules::with_later_ops(nid);
            r.slot_ms = 21_600_000;
            r.max_roster_keys = keys;
            r.section_caps[4] = SectionCap { max_items: 4, max_bytes: 700, max_ru: 0 };
            r
        };
        // Four slots a day; the head at slot 2,000, day n0 + 500, its
        // window days n0 + 494 to n0 + 500; the change from day n0 + 497.
        let head = 2_000u64;
        let at = 1_988u64;
        for (before, after) in [(2u16, 3u16), (3, 2)] {
            let sched = Schedule::new_l(
                vec![
                    Entry::new(1, rules(before).params(), 0, t0),
                    Entry::new(1, rules(after).params(), at, t0 + at * 21_600_000),
                ],
                nid,
            );
            let regs = rules(before).max_registrations() as usize;
            assert_eq!(regs, 4, "FAULTS at 700 bytes");
            let mut s = State::new();
            let mut lists = BTreeMap::new();
            for d in n0 + 494..=n0 + 500 {
                let n = if d < n0 + 497 { before } else { after };
                typed::put(&mut s, &keys::roster(d), &Roster { keys: u32::from(n), w: 1, ..Roster::default() })
                    .unwrap();
                let e = |i: u32| RosterEntry {
                    key_id: [i as u8; 32],
                    pubkey: bls_key(d, i),
                    account: [1; 32],
                    weight: 1,
                    first: false,
                    active: true,
                };
                lists.insert(d, (0..u32::from(n)).map(e).collect::<Vec<_>>());
            }
            let lists = Lists(lists);
            for b in (0..1_024u64).rev() {
                for j in 0..regs as u32 {
                    let i = b as u32 * 16 + j;
                    let mut id = [0u8; 32];
                    id[..4].copy_from_slice(&i.to_be_bytes());
                    staged::put_foreign_key(&mut s, &id, &bls_key(0, i), head - b).unwrap();
                }
            }
            let want = kept_keys(&s, &lists, n0 + 500, |d| fault_window_days(&sched, d), head).unwrap();
            let roster_keys = 3 * usize::from(before) + 4 * usize::from(after);
            assert_eq!(want.len(), roster_keys + regs * 1_024);
            let most = most_points(&sched, n0 + 500);
            assert_eq!(most, 7 * 3 + regs * 1_024, "the largest maxRosterKeys over the window");
            let started = 7 * usize::from(before) + regs * 1_024;
            let mut plain = Kept(KeyPoints::new(started.min(7 * usize::from(after) + regs * 1_024)));
            let short = sync(&mut plain, &s, &lists, n0 + 500, |d| fault_window_days(&sched, d), head).unwrap();
            assert!(short.declined > 0, "{before} to {after}: a store not raised declines");
            let mut node = Kept(KeyPoints::new(started.min(7 * usize::from(after) + regs * 1_024)));
            let got = sync_head(&mut node, &s, &lists, &sched, head).unwrap();
            assert_eq!((got.held, got.declined), (want.len(), 0), "{before} to {after}");
            assert_eq!(node.0.max(), most);
        }
    }

    #[test]
    fn prepared_point_retention_is_bound_to_the_synced_head() {
        let (s, mut lists) = world(&[100, 101, 108]);
        let mut set = Set { keys: BTreeSet::new(), max: 4 };
        let cold = pk(100, 1);
        assert!(!set.holds(&cold));
        let first = sync(&mut set, &s, &lists, 100, |_| 5, 10).unwrap();
        assert_eq!((first.held, first.added, first.declined), (2, 2, 0));
        assert!(set.holds(&cold));
        // A new roster at the same height on a sibling branch does not
        // inherit a hot point until sync installs the new head.
        lists.0.get_mut(&100).unwrap()[0].pubkey = pk(100, 3);
        assert!(!set.holds(&pk(100, 3)));
        assert_eq!(sync(&mut set, &s, &lists, 100, |_| 5, 10).unwrap().added, 1);
        assert!(!set.holds(&cold));
        assert!(set.holds(&pk(100, 3)));
        // A future fix is cold before sync, hot after sync. A retained
        // state record older than the window does not retain the key.
        assert!(!set.holds(&pk(101, 1)));
        assert_eq!(sync(&mut set, &s, &lists, 101, |_| 5, 11).unwrap().added, 2);
        assert!(set.holds(&pk(101, 1)));
        assert_eq!(sync(&mut set, &s, &lists, 108, |_| 5, 18).unwrap().held, 2);
        assert!(!set.holds(&pk(101, 1)));
        assert!(records::exists(&s, &keys::roster(101)).unwrap());
        assert!(set.holds(&pk(108, 1)));
    }

    /// L1: a sync leaves the store holding exactly the head's set, however
    /// full of other keys it was: a fork's kind-3 keys and a gap's earlier
    /// fixes' rosters, kept by nothing a block did but there all the same.
    /// It drops before it keeps, so a store the size of the set takes the
    /// set from any start; a second sync changes nothing; from an empty
    /// store, as at a restart, it keeps exactly the set; one key smaller,
    /// one key is declined. Mutants: no drop; no keep; the keep before the
    /// drop.
    #[test]
    fn a_sync_holds_the_store_to_the_heads_set() {
        let (mut s, lists) = world(&[94, 95, 96, 97, 98, 99, 100]);
        staged::put_foreign_key(&mut s, &[7; 32], &[7; 48], 2_000).unwrap();
        let want = kept_keys(&s, &lists, 100, |_| 5, 2_100).unwrap();
        assert_eq!(want.len(), 15);
        let stale: BTreeSet<[u8; 48]> = (0..want.len() as u8).map(|i| [0x80 | i; 48]).collect();
        let mut store = Set { keys: stale.clone(), max: want.len() };
        let got = sync(&mut store, &s, &lists, 100, |_| 5, 2_100).unwrap();
        assert_eq!(got, Synced { held: 15, added: 15, declined: 0 });
        assert_eq!(store.keys, want, "exactly the head's set");
        let again = sync(&mut store, &s, &lists, 100, |_| 5, 2_100).unwrap();
        assert_eq!(again, Synced { held: 15, added: 0, declined: 0 });
        // A node that loads, its store empty: the sync keeps the set.
        let mut empty = Set { keys: BTreeSet::new(), max: want.len() };
        assert_eq!(sync(&mut empty, &s, &lists, 100, |_| 5, 2_100).unwrap().added, 15);
        assert_eq!(empty.keys, want, "from an empty store, exactly kept_keys");
        let mut small = Set { keys: stale, max: want.len() - 1 };
        assert_eq!(sync(&mut small, &s, &lists, 100, |_| 5, 2_100).unwrap().declined, 1);
        assert!(small.keys.is_subset(&want));
    }

    /// `fixed_day` and `fault_window_days` from the schedule: the next day
    /// once its Roster record is held; a value an entry raises within a day
    /// counts for that day.
    #[test]
    fn the_heads_day_and_window() {
        use chain_tx::rules::Rules;
        use chain_tx::schedule::Entry;
        let nid = [9; 32];
        let mut r = Rules::with_later_ops(nid);
        r.slot_ms = 21_600_000;
        let mut raised = r.clone();
        raised.fault_window_days = r.fault_window_days + 3;
        let n0 = 20_000u32;
        let t0 = u64::from(n0) * DAY_MS;
        // The raise activates at 06:00 of day n0 + 2, slot 9.
        let sched = Schedule::new_l(
            vec![Entry::new(1, r.params(), 0, t0), Entry::new(1, raised.params(), 9, t0 + 2 * DAY_MS + 21_600_000)],
            nid,
        );
        let w = r.fault_window_days;
        assert_eq!(fault_window_days(&sched, n0 + 1), w);
        assert_eq!(fault_window_days(&sched, n0 + 2), w + 3, "raised within the day");
        assert_eq!(fault_window_days(&sched, n0 + 3), w + 3);
        assert_eq!(fault_window_days(&sched, n0 - 1), 0, "before the schedule");
        let (mut s, _) = world(&[n0 + 1]);
        assert_eq!(fixed_day(&s, &sched, 5).unwrap(), n0 + 1, "slot 5 is day n0 + 1, its own roster");
        typed::put(&mut s, &keys::roster(n0 + 2), &Roster { keys: 2, w: 1, ..Roster::default() }).unwrap();
        assert_eq!(fixed_day(&s, &sched, 5).unwrap(), n0 + 2, "the next day's fix done");
    }

    /// L3: the bound by what a store of it holds, not by its formula. The
    /// most a head reads at the launch faultWindowDays, with 2 keys a
    /// roster: the rosters of days 94 to 100 and 24 live ForeignKeys a
    /// block for the 1,024 slots of their life; beside them a roster a
    /// raise holds (day 93) and the block's 24 just past their life, which
    /// it does not read. A `KeyPoints` of `bound(2, 5)` syncs to all of
    /// them and declines none; one point smaller, it declines one.
    /// Mutants: the bound at w + 3 rosters, or 24 x 1,025.
    #[test]
    fn a_store_of_the_bound_holds_the_most_a_head_reads() {
        use ::keys::bls::KeyPoints;
        let pk = bls_key;
        let mut s = State::new();
        let mut lists = BTreeMap::new();
        for d in 93..=100u32 {
            typed::put(&mut s, &keys::roster(d), &Roster { keys: 2, w: 1, ..Roster::default() }).unwrap();
            let e = |i: u32| RosterEntry {
                key_id: [i as u8; 32],
                pubkey: pk(d, i),
                account: [1; 32],
                weight: 1,
                first: false,
                active: true,
            };
            lists.insert(d, vec![e(0), e(1)]);
        }
        let lists = Lists(lists);
        let slot = 5_000u64;
        let per_block = 24u32;
        for b in (0..=1_024u32).rev() {
            let written = slot - u64::from(b);
            for j in 0..per_block {
                let i = b * per_block + j;
                let mut id = [0u8; 32];
                id[..4].copy_from_slice(&i.to_be_bytes());
                staged::put_foreign_key(&mut s, &id, &pk(0, i), written).unwrap();
            }
        }
        let n = 2;
        let bound = KeyPoints::bound(n, 5);
        let want = kept_keys(&s, &lists, 100, |_| 5, slot).unwrap();
        assert_eq!(want.len(), 7 * n + 24 * 1_024, "the head reads 7 rosters and 1,024 blocks' keys");
        assert!(
            !want.contains(&pk(93, 0)) && !want.contains(&pk(0, 1_024 * per_block)),
            "not the raise's, nor the expired"
        );
        let mut full = Kept(KeyPoints::new(bound));
        let got = sync(&mut full, &s, &lists, 100, |_| 5, slot).unwrap();
        assert_eq!((got.held, got.declined), (want.len(), 0), "a store of the bound holds the head's set");
        assert_eq!(full.0.len(), bound, "and is full");
        let mut short = Kept(KeyPoints::new(bound - 1));
        assert_eq!(sync(&mut short, &s, &lists, 100, |_| 5, slot).unwrap().declined, 1, "one point smaller");
    }
}
