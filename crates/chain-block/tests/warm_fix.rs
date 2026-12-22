//! The roster fix read warm and cold (CHAIN-SPEC 8.1; no rule changes):
//! with the candidates' entries and the admitted accounts' AccountKeys
//! read from `warm::Warm`'s copy, the fix must give the same roster record,
//! list and retention, the same work, and write the same records, so the
//! same roots.
//!
//! The candidate bound's case is `ignored` here, since its world takes long
//! to build in a debug build: run it with
//! `cargo test -p chain-block --release --test warm_fix -- --ignored`. The
//! release example `warm_fix` runs it too, with the times.

mod fix_world;

use chain_block::warm::Warm;
use chain_exec::consensus::roster::Fixed;
use chain_exec::typed::{self, AccountKeys, CandidateAt};
use chain_state::keys::{self, family, family_of};
use chain_state::state::Diff;
use chain_state::Overlay;
use fix_world::{build, fix, World, BOUND_ADMITTED, BOUND_CANDIDATES};

/// The fix run cold and warm: the same result, work included, and the same
/// writes and roots.
fn same_both_ways(w: &World) -> (Fixed, Diff) {
    let (cold, cold_diff) = fix(w, &w.s);
    let warm = Warm::build(&w.s).unwrap();
    let view = warm.view(&w.s);
    assert!(view.is_warm());
    let (hot, hot_diff) = fix(w, &view);
    assert_eq!(hot, cold, "the roster, its list, the retention and the work");
    assert_eq!(hot_diff, cold_diff, "every record written");
    let roots = |d: &Diff| w.s.prepare(d.clone()).unwrap().roots();
    assert_eq!(roots(&hot_diff), roots(&cold_diff));
    (cold, cold_diff)
}

#[test]
fn a_warm_fix_is_the_cold_fix_in_a_mixed_world() {
    // Candidates whose lease ended are passed over and marked in LapseBits,
    // ones of weight 0 left out, excluded ones passed over by the
    // admission: the same both ways.
    let w = build(3_000, 200, true);
    let (f, diff) = same_both_ways(&w);
    assert_eq!(f.entries.len(), 200, "the admitted accounts");
    assert!(!f.settled, "the full fix, not the day before's kept");
    let marked = diff.iter().filter(|(k, v)| family_of(k) == Some(family::LAPSE_BITS) && v.is_some()).count();
    assert!(marked > 0, "candidates whose lease ended are marked");
    let weight = |i: u32| typed::get::<CandidateAt, _>(&w.s, &keys::candidate_at(i)).unwrap().weight;
    assert!((0..w.candidates).any(|i| weight(i) == 0), "candidates of weight 0, left out");
}

#[test]
fn the_bench_world_fixes_the_same_warm_and_cold() {
    let w = build(2_000, 150, false);
    let (f, _) = same_both_ways(&w);
    assert_eq!(f.entries.len(), 150);
}

#[test]
fn a_copy_that_answers_one_record_otherwise_is_caught() {
    // The comparison is sharp, work included. A copy that gives one
    // admitted account's AccountKeys without one NAMED key of share 0, so
    // given no weight, leaves the roster the same but prices one
    // key the less, 500 RU, and the comparison of `Fixed` catches it.
    let w = build(2_000, 150, false);
    let (cold, _) = fix(&w, &w.s);
    let warm = Warm::build(&w.s).unwrap();
    let view = warm.view(&w.s);
    let k = keys::account_keys(&fix_world::account(w.candidates - 1));
    let mut altered = Overlay::new(&view);
    let mut ak = typed::get::<AccountKeys, _>(&altered, &k).unwrap();
    let at = ak.keys.iter().rposition(|n| n.share == 0).unwrap();
    ak.keys.remove(at);
    typed::put(&mut altered, &k, &ak).unwrap();
    let (hot, _) = fix(&w, &altered);
    assert_eq!(hot.entries, cold.entries, "the same roster");
    assert_eq!(cold.work - hot.work, 500, "one NAMED key priced the less");
    assert_ne!(hot, cold);
}

#[test]
fn a_copy_of_another_state_fixes_cold() {
    // A copy that is not of the state reads nothing from memory, so the
    // fix is the cold one.
    let w = build(500, 50, true);
    let other = build(400, 50, true);
    let warm = Warm::build(&other.s).unwrap();
    let view = warm.view(&w.s);
    assert!(!view.is_warm());
    assert_eq!(fix(&w, &view), fix(&w, &w.s));
}

#[test]
#[ignore = "the candidate bound's world: run in release"]
fn a_warm_fix_is_the_cold_fix_at_the_candidate_bound() {
    let w = build(BOUND_CANDIDATES, BOUND_ADMITTED, false);
    let (f, _) = same_both_ways(&w);
    assert_eq!(f.entries.len() as u32, BOUND_ADMITTED);
}
