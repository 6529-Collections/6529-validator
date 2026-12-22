//! CHAIN-SPEC 6.5's held evidence through the hold machine: 8.9's
//! `staged.bundle` vectors (a vote pair's variants, the light-key attack,
//! the cross-fork class-S run) and the reference's room cases, then a case
//! for each rule they don't pin, written from 6.5's text.

use std::collections::BTreeMap;

use chain_node::sm::bundles::core::bundle_max_bytes;
use chain_node::sm::bundles::hold::{
    Cfg, Effect, Event, Hold, Illegal, Pair, Status, Variant, MAX_BUNDLES, MAX_BYTES, PER_PAIR,
};
use chain_tx::hash::{keccak256, B32};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/p61-bundles.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// The reference's byte-string roots, right-padded to 32 bytes, which
/// keeps their order.
fn named(name: &str) -> B32 {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

fn kk(name: &str) -> B32 {
    keccak256(name.as_bytes())
}

fn weights(ws: &[(&str, u64)]) -> BTreeMap<B32, u64> {
    ws.iter().map(|(k, w)| (kk(k), *w)).collect()
}

/// A variant of `pair` on day 0, its earlier vote at `slot`.
fn variant(pair: Pair, root: B32, weights: BTreeMap<B32, u64>, slot: u64) -> Variant {
    // Each key its own account: a variant marks the keys it proves.
    let marks = weights.keys().copied().collect();
    Variant { pair, root, weights, marks, early_slot: slot, early_day: 0, day: 0, bytes: 1_000 }
}

fn status(fx: &[Effect]) -> Status {
    fx.iter()
        .find_map(|e| match e {
            Effect::Status { status, .. } => Some(*status),
            _ => None,
        })
        .unwrap()
}

fn add(h: &mut Hold, v: Variant) -> (Status, Vec<Effect>) {
    let fx = h.apply(Event::Checked(v));
    (status(&fx), fx)
}

/// The reference's two-byte pairs.
fn pr(x: u8) -> Pair {
    ([x; 32], [x + 1; 32])
}

/// `heldByVotePair`: K's own two votes are held; the whole bundle of K and
/// K2 adds K2's weight and is held beside it; K's again is a duplicate;
/// and the variant without its live keys adds nothing and joins only the
/// union.
#[test]
fn a_vote_pairs_variants() {
    let v = vectors();
    let mut h = Hold::new(Cfg::default());
    let mut words = Vec::new();
    for step in v["heldByVotePair"].as_array().unwrap() {
        let ds = step["voteDigests"].as_array().unwrap();
        let pair = (b32(&ds[0]), b32(&ds[1]));
        let ws: BTreeMap<B32, u64> =
            step["weights"].as_array().unwrap().iter().map(|x| (b32(&x[0]), x[1].as_u64().unwrap())).collect();
        let (s, _) = add(&mut h, variant(pair, b32(&step["chunkRoot"]), ws, 1));
        assert_eq!(s.word(), step["held"].as_str().unwrap(), "{}", step["name"]);
        words.push(s.word());
    }
    assert_eq!(words, ["held", "held", "duplicate", "union"]);
    let ds = v["heldByVotePair"][1]["voteDigests"].as_array().unwrap().clone();
    let r = h.record(&(b32(&ds[0]), b32(&ds[1]))).unwrap();
    assert_eq!(r.union.len(), 2);
    assert_eq!(r.held_weight(), 100);
}

/// `lightKeyAttack`: the honest variant proves h1, h2 and l1, and the
/// coalition's l1 to l5. The union keeps every mark and the heavy variant
/// stays held. Three variants of one heavy key each fill the pair, and the
/// one adding 30 replaces the light one, which adds least.
#[test]
fn the_light_key_attack() {
    let v = vectors();
    let a = &v["lightKeyAttack"];
    let pair = (b32(&a["pair"][0]), b32(&a["pair"][1]));
    let heavy = weights(&[("h1", 40), ("h2", 40), ("l1", 1)]);
    let light = weights(&[("l1", 1), ("l2", 1), ("l3", 1), ("l4", 1), ("l5", 1)]);
    let as_vec = |w: &BTreeMap<B32, u64>| w.iter().map(|(k, x)| (*k, *x)).collect::<Vec<_>>();
    let vec_of =
        |j: &Value| j.as_array().unwrap().iter().map(|x| (b32(&x[0]), x[1].as_u64().unwrap())).collect::<Vec<_>>();
    assert_eq!(as_vec(&heavy), vec_of(&a["honestWeights"]));
    assert_eq!(as_vec(&light), vec_of(&a["lightWeights"]));
    let mut h = Hold::new(Cfg::default());
    assert_eq!(add(&mut h, variant(pair, named("r-honest"), heavy.clone(), 1)).0, Status::Held);
    assert_eq!(add(&mut h, variant(pair, named("r-light"), light.clone(), 1)).0, Status::Held);
    assert_eq!(h.record(&pair).unwrap().held_weight(), 85);
    // With room for one variant, the light one, more keys but less weight,
    // joins only the union and the heavy one stays.
    let mut one = Hold::new(Cfg { per_pair: 1, ..Cfg::default() });
    add(&mut one, variant(pair, named("r-honest"), heavy, 1));
    assert_eq!(add(&mut one, variant(pair, named("r-light"), light, 1)).0, Status::Union);
    assert_eq!(one.record(&pair).unwrap().held.keys().copied().collect::<Vec<_>>(), vec![named("r-honest")]);
    assert_eq!(one.record(&pair).unwrap().union.len(), 7);
    assert_eq!(add(&mut h, variant(pair, named("r-m1"), weights(&[("m1", 5)]), 1)).0, Status::Held);
    assert_eq!(add(&mut h, variant(pair, named("r-m2"), weights(&[("m2", 9)]), 1)).0, Status::Held);
    let (s, fx) = add(&mut h, variant(pair, named("r-m3"), weights(&[("m3", 30)]), 1));
    let fifth = a["fifth"].as_array().unwrap();
    assert_eq!(s.word(), fifth[0].as_str().unwrap());
    let replaced = hex(fifth[1].as_str().unwrap());
    assert_eq!(s, Status::Replaced(named(std::str::from_utf8(&replaced).unwrap())));
    assert!(fx.contains(&Effect::Release { root: named("r-light") }), "its bytes go");
    let r = h.record(&pair).unwrap();
    assert_eq!(r.held_weight(), a["heldWeight"].as_u64().unwrap());
    let union: Vec<B32> = a["union"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(r.union.iter().copied().collect::<Vec<_>>(), union);
    assert_eq!(h.proven(0), union, "the light keys stay marked");
}

fn hex(s: &str) -> Vec<u8> {
    let h = s.trim_start_matches("0x");
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

/// The reference's room case: past the bundle cap the bundles of the
/// record whose keys weigh least go, then the oldest earlier vote, then the
/// lower pair. The record keeps its roots and the day its marks. A
/// throwaway key's flood of newer weight-1 pairs lets go only its own
/// bundles, and when room frees the heaviest record is fetched again.
/// Restore's rechecks go by the earlier vote, then the pair.
#[test]
fn room_and_a_throwaway_keys_flood() {
    let mut h = Hold::new(Cfg { max_bundles: 3, ..Cfg::default() });
    add(&mut h, variant(pr(40), named("r40"), weights(&[("big", 90)]), 3));
    add(&mut h, variant(pr(50), named("r50"), weights(&[("mid", 20)]), 3));
    for i in 1..9u8 {
        add(&mut h, variant(pr(i), named(&format!("f{i}")), weights(&[(&format!("t{i}"), 1)]), 100 + u64::from(i)));
    }
    assert!(!h.record(&pr(40)).unwrap().held.is_empty() && !h.record(&pr(50)).unwrap().held.is_empty());
    assert_eq!((h.records().count(), h.bundles(), h.proven(0).len()), (10, 3, 10));
    // The flood's let-go records keep their roots, and the day its union.
    let r1 = h.record(&pr(1)).unwrap();
    assert!(r1.held.is_empty() && r1.roots == vec![named("f1")]);
    assert!(h.proven(0).contains(&kk("t1")));
    let fx = h.apply(Event::Head { first_day: 0, proven: vec![pr(40)] });
    assert_eq!(
        fx,
        vec![Effect::Release { root: named("r40") }, Effect::Refetch { pair: pr(1), roots: vec![named("f1")] }],
        "nothing for fork choice: the union keeps the proven keys"
    );
    assert!(h.proven(0).contains(&kk("big")));
    assert_eq!(h.restore_order(), vec![named("r50"), named("f8")]);
}

/// The reference's tie: two records of equal weight and slot, the lower
/// pair's bundles go.
#[test]
fn room_ties_go_to_the_lower_pair() {
    let mut h = Hold::new(Cfg { max_bundles: 2, ..Cfg::default() });
    let (hi, lo, new) = (pr(9), pr(1), pr(5));
    add(&mut h, variant(hi, named("a"), weights(&[("a", 1)]), 3));
    add(&mut h, variant(lo, named("b"), weights(&[("b", 1)]), 3));
    add(&mut h, variant(new, named("c"), weights(&[("c", 1)]), 7));
    assert!(h.record(&lo).unwrap().held.is_empty());
    assert!(!h.record(&hi).unwrap().held.is_empty() && !h.record(&new).unwrap().held.is_empty());
}

/// `crossForkClassS`: double voters fill 64 vote pairs of a cross-fork
/// epoch, 6 keys of weight 10 each. Each pair comes first as a variant of
/// 3 keys, then whole: 128 bundles, past the cap of 64. Every key is
/// marked. The proofs land one a block, the heaviest held first, each
/// record let go once proven and the next fetched again as room frees, and
/// class S crosses a third of W - F at the 51st. The union keeps its 384
/// marks after the proofs, and a proven pair's variant only joins it.
#[test]
fn a_cross_fork_epoch_of_double_votes() {
    let v = vectors();
    let c = &v["crossForkClassS"];
    let pc = |i: u8| -> Pair {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        (a[0], a[1], b[0], b[1]) = (200, i, 201, i);
        (a, b)
    };
    let mut h = Hold::new(Cfg::default());
    let mut whole: BTreeMap<Pair, BTreeMap<B32, u64>> = BTreeMap::new();
    for i in 0..64u8 {
        let ks: Vec<(String, u64)> = (0..6).map(|j| (format!("c{i}.{j}"), 10)).collect();
        let all: BTreeMap<B32, u64> = ks.iter().map(|(k, w)| (kk(k), *w)).collect();
        // The reference's first three by insertion order, which is by j.
        let first: BTreeMap<B32, u64> = ks[..3].iter().map(|(k, w)| (kk(k), *w)).collect();
        whole.insert(pc(i), all.clone());
        add(&mut h, variant(pc(i), named(&format!("h{i:02}")), first, 1));
        add(&mut h, variant(pc(i), named(&format!("w{i:02}")), all, 1));
    }
    assert_eq!(h.proven(0).len() as u64, c["marked"].as_u64().unwrap());
    assert_eq!(h.bundles() as u64, c["bundlesAtFirst"].as_u64().unwrap());
    assert_eq!(h.records().count() as u64, c["pairs"].as_u64().unwrap());
    let w_f = c["wf"].as_u64().unwrap();
    let (mut proven, mut landed, mut crossed) = (0u64, 0u64, None);
    for slot in 1..=1_024u64 {
        let ready = h
            .records()
            .filter(|(_, r)| !r.held.is_empty())
            .map(|(p, r)| (std::cmp::Reverse(r.held_weight()), r.early_slot, *p))
            .min();
        let Some((w, _, y)) = ready else { break };
        proven += w.0;
        landed += 1;
        let fx = h.apply(Event::Head { first_day: 0, proven: vec![y] });
        if crossed.is_none() && 3 * proven > w_f {
            crossed = Some(slot);
        }
        for e in fx {
            if let Effect::Refetch { pair, .. } = e {
                add(&mut h, variant(pair, named("w-again"), whole[&pair].clone(), 1));
            }
        }
    }
    assert_eq!(landed, c["proofsLanded"].as_u64().unwrap());
    assert_eq!(proven, c["provenWeight"].as_u64().unwrap());
    assert_eq!(crossed, c["classSAtProof"].as_u64());
    // Every record proven and let go, the day's union keeps every mark, and
    // a variant of a proven pair heard again only joins the union.
    assert_eq!(h.records().count(), 0);
    assert_eq!(h.proven(0).len() as u64, c["markedAfterProofs"].as_u64().unwrap());
    let (again, _) = add(&mut h, variant(pc(0), named("w-later"), whole[&pc(0)].clone(), 1));
    assert_eq!(again.word(), c["provenVariantAgain"].as_str().unwrap());
}

/// 6.5: a checked variant's new keys join its day's union, which is the
/// marks; keys already in it join nothing. A pair whose keys are all in
/// the union keeps no record.
#[test]
fn new_keys_join_the_days_union() {
    let mut h = Hold::new(Cfg::default());
    let p = pr(1);
    let (_, fx) = add(&mut h, variant(p, named("r1"), weights(&[("a", 5), ("b", 5)]), 1));
    let mut ab = vec![kk("a"), kk("b")];
    ab.sort();
    assert!(fx.contains(&Effect::Union { day: 0, keys: ab }));
    let (_, fx) = add(&mut h, variant(p, named("r2"), weights(&[("b", 5), ("c", 5)]), 1));
    assert!(fx.contains(&Effect::Union { day: 0, keys: vec![kk("c")] }));
    let (s, fx) = add(&mut h, variant(p, named("r3"), weights(&[("a", 5)]), 1));
    assert_eq!(s, Status::Union);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Union { .. })));
    let (s, fx) = add(&mut h, variant(pr(5), named("r4"), weights(&[("c", 5)]), 1));
    assert_eq!(fx, vec![Effect::Status { root: named("r4"), status: Status::Union }]);
    assert_eq!(s, Status::Union);
    assert!(h.record(&pr(5)).is_none());
    // Another day's union is its own.
    let other = Variant { day: 1, early_day: 1, ..variant(pr(7), named("r5"), weights(&[("a", 5)]), 2) };
    let fx = h.apply(Event::Checked(other));
    assert!(fx.contains(&Effect::Union { day: 1, keys: vec![kk("a")] }));
}

/// 6.5's let-go at a head: a record whose earlier vote's day leaves the
/// fault window goes with its bundles, and a record whose kind-1 item is
/// on the head's chain goes too. Only a day leaving the window takes its
/// union out: a later in-window proof of the same keys needs no new mark,
/// and the union still holds them.
#[test]
fn letting_go_at_a_head() {
    let mut h = Hold::new(Cfg::default());
    let old = Variant { early_day: 3, day: 3, ..variant(pr(1), named("old"), weights(&[("a", 1)]), 10) };
    let mid = Variant { early_day: 4, day: 5, ..variant(pr(3), named("mid"), weights(&[("b", 1)]), 20) };
    let new = Variant { early_day: 5, day: 5, ..variant(pr(5), named("new"), weights(&[("c", 1)]), 30) };
    for x in [old, mid, new] {
        h.apply(Event::Checked(x));
    }
    let fx = h.apply(Event::Head { first_day: 4, proven: vec![] });
    assert_eq!(fx, vec![Effect::Release { root: named("old") }, Effect::UnionOut { day: 3 }]);
    assert!(h.proven(3).is_empty() && h.record(&pr(1)).is_none());
    let fx = h.apply(Event::Head { first_day: 5, proven: vec![pr(5)] });
    assert_eq!(
        fx,
        vec![Effect::Release { root: named("mid") }, Effect::Release { root: named("new") }],
        "mid's earlier vote left the window; new is proven; day 5 stays"
    );
    assert_eq!(h.proven(5).len(), 2, "day 5's union keeps b and c");
    // A later in-window pair proving b: no new mark, and b stays marked.
    let again = Variant { early_day: 5, day: 5, ..variant(pr(9), named("again"), weights(&[("b", 1)]), 40) };
    let fx = h.apply(Event::Checked(again));
    assert_eq!(fx, vec![Effect::Status { root: named("again"), status: Status::Union }]);
    assert!(h.proven(5).contains(&kk("b")));
}

/// 6.5 and the reference's `HeldBundles.add`: a record let go for room
/// keeps its roots, and its day keeps its union; nothing leaves the union.
#[test]
fn room_keeps_the_union() {
    let mut h = Hold::new(Cfg { max_bundles: 1, ..Cfg::default() });
    add(&mut h, variant(pr(1), named("light"), weights(&[("a", 1)]), 1));
    let (_, fx) = add(&mut h, variant(pr(3), named("heavy"), weights(&[("b", 9)]), 1));
    assert!(fx.contains(&Effect::Release { root: named("light") }));
    assert!(!fx.iter().any(|e| matches!(e, Effect::UnionOut { .. })));
    assert_eq!(h.proven(0).len(), 2);
    assert_eq!(h.record(&pr(1)).unwrap().roots, vec![named("light")]);
}

/// The byte bound lets bundles go as the count bound does. Its default is
/// 64 of the largest bundle at 3.2's seats edge.
#[test]
fn the_byte_bound() {
    let mut edge = chain_tx::Rules::v1([0; 32]);
    assert_eq!(bundle_max_bytes(&edge), 355_726, "the launch values");
    edge.max_roster_keys = 14_920;
    assert_eq!(bundle_max_bytes(&edge), 384_566, "3.2's seats edge");
    assert_eq!((PER_PAIR, MAX_BUNDLES, MAX_BYTES), (4, 64, 64 * bundle_max_bytes(&edge)));
    let mut h = Hold::new(Cfg { max_bytes: 2_500, ..Cfg::default() });
    add(&mut h, variant(pr(1), named("x"), weights(&[("a", 1)]), 1));
    add(&mut h, variant(pr(3), named("y"), weights(&[("b", 5)]), 1));
    let (s, _) = add(&mut h, variant(pr(5), named("z"), weights(&[("c", 3)]), 1));
    assert_eq!(s, Status::Held);
    assert_eq!((h.bundles(), h.bytes()), (2, 2_000));
    assert!(h.record(&pr(1)).unwrap().held.is_empty(), "the lightest went");
    // The new variant itself can be the one room lets go: stored.
    let (s, _) = add(&mut h, variant(pr(7), named("w"), weights(&[("d", 2)]), 1));
    assert_eq!(s, Status::Stored);
}

/// A held bundle whose recheck fails goes; its keys stay in the union, and
/// its record is fetched again, but not from that root. A Failed for a
/// root no record holds is reported and changes nothing.
#[test]
fn a_failed_recheck() {
    let mut h = Hold::new(Cfg::default());
    let p = pr(1);
    add(&mut h, variant(p, named("held"), weights(&[("a", 1), ("b", 5)]), 1));
    // Another announcer's variant adds nothing: not held, but its root is
    // one to fetch from.
    assert_eq!(add(&mut h, variant(p, named("other"), weights(&[("a", 1)]), 1)).0, Status::Union);
    let fx = h.apply(Event::Failed { root: named("held") });
    assert_eq!(
        fx,
        vec![Effect::Release { root: named("held") }, Effect::Refetch { pair: p, roots: vec![named("other")] }]
    );
    assert_eq!(h.proven(0).len(), 2, "a and b stay marked");
    let before = h.clone();
    assert_eq!(
        h.apply(Event::Failed { root: named("held") }),
        vec![Effect::Illegal(Illegal::NotHeld { root: named("held") })]
    );
    assert_eq!(h, before);
}

/// When room frees, each event asks for as many records as it freed, not
/// for every free slot.
#[test]
fn refetch_as_many_as_freed() {
    let mut h = Hold::new(Cfg { max_bundles: 3, ..Cfg::default() });
    add(&mut h, variant(pr(1), named("a"), weights(&[("a", 10)]), 1));
    add(&mut h, variant(pr(3), named("b"), weights(&[("b", 9)]), 1));
    add(&mut h, variant(pr(5), named("c"), weights(&[("c", 8)]), 1));
    add(&mut h, variant(pr(7), named("d"), weights(&[("d", 20)]), 1));
    add(&mut h, variant(pr(9), named("e"), weights(&[("e", 30)]), 1));
    assert!(h.record(&pr(3)).unwrap().held.is_empty() && h.record(&pr(5)).unwrap().held.is_empty());
    let fx = h.apply(Event::Failed { root: named("d") });
    assert_eq!(fx.iter().filter(|e| matches!(e, Effect::Refetch { .. })).count(), 1);
    // Room for two now, but this event freed one.
    let fx = h.apply(Event::Failed { root: named("e") });
    let re: Vec<Pair> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Refetch { pair, .. } => Some(*pair),
            _ => None,
        })
        .collect();
    assert_eq!(re, vec![pr(3)], "the heaviest without bundles, once");
}

/// No refetch while the bytes held are at their bound.
#[test]
fn refetch_respects_the_byte_bound() {
    let mut h = Hold::new(Cfg { max_bundles: 2, max_bytes: 2_000, ..Cfg::default() });
    h.apply(Event::Checked(Variant { bytes: 2_000, ..variant(pr(1), named("big"), weights(&[("a", 9)]), 1) }));
    h.apply(Event::Checked(Variant { bytes: 0, ..variant(pr(3), named("zero"), weights(&[("b", 5)]), 1) }));
    h.apply(Event::Checked(Variant { bytes: 0, ..variant(pr(5), named("next"), weights(&[("c", 7)]), 1) }));
    assert!(h.record(&pr(3)).unwrap().held.is_empty(), "let go for room");
    let fx = h.apply(Event::Failed { root: named("next") });
    assert_eq!(h.bytes(), 2_000);
    assert!(!fx.iter().any(|e| matches!(e, Effect::Refetch { .. })), "no room for bytes");
}
/// What an announced variant must add to be fetched: anything while the
/// node keeps no record of its pair, any weight while the record has room,
/// else more than the least a held variant adds.
#[test]
fn what_a_variant_must_add() {
    let mut h = Hold::new(Cfg { per_pair: 2, ..Cfg::default() });
    let p = pr(1);
    assert_eq!(h.needed(&p), None);
    add(&mut h, variant(p, named("r1"), weights(&[("a", 5)]), 1));
    assert_eq!(h.needed(&p), Some(0));
    add(&mut h, variant(p, named("r2"), weights(&[("a", 5), ("b", 3)]), 1));
    assert_eq!(h.needed(&p), Some(0), "full, and r1 adds nothing past r2");
    let r = h.record(&p).unwrap();
    assert_eq!(r.held.len(), 2);
    // Full, each adding something: the least a held variant adds.
    let mut h = Hold::new(Cfg { per_pair: 2, ..Cfg::default() });
    add(&mut h, variant(p, named("r1"), weights(&[("a", 5)]), 1));
    add(&mut h, variant(p, named("r2"), weights(&[("b", 3)]), 1));
    assert_eq!(h.needed(&p), Some(3));
}

/// 6.5's replacement order with the record full: strictly more weight;
/// on equal weight more keys; on equal keys the lower root.
#[test]
fn replacement_ties() {
    let p = pr(1);
    let full = |h: &mut Hold| {
        add(h, variant(p, named("m"), weights(&[("a", 10)]), 1));
    };
    // Equal weight added, more keys: replaces.
    let mut h = Hold::new(Cfg { per_pair: 1, ..Cfg::default() });
    full(&mut h);
    let (s, _) = add(&mut h, variant(p, named("n"), weights(&[("b", 4), ("c", 6)]), 1));
    assert_eq!(s, Status::Replaced(named("m")));
    // Equal weight and keys: the lower root wins.
    let mut h = Hold::new(Cfg { per_pair: 1, ..Cfg::default() });
    full(&mut h);
    assert_eq!(add(&mut h, variant(p, named("z"), weights(&[("b", 10)]), 1)).0, Status::Union);
    assert_eq!(add(&mut h, variant(p, named("a"), weights(&[("c", 10)]), 1)).0, Status::Replaced(named("m")));
    // Less weight never replaces.
    let mut h = Hold::new(Cfg { per_pair: 1, ..Cfg::default() });
    full(&mut h);
    assert_eq!(add(&mut h, variant(p, named("x"), weights(&[("b", 1), ("c", 1), ("d", 1)]), 1)).0, Status::Union);
}

/// A record keeps the last 4 roots that announced it.
#[test]
fn the_last_four_roots() {
    let mut h = Hold::new(Cfg::default());
    let p = pr(1);
    for i in 0..6u64 {
        add(&mut h, variant(p, named(&format!("r{i}")), weights(&[(&format!("k{i}"), 1)]), 1));
    }
    let roots: Vec<B32> = (2..6).map(|i| named(&format!("r{i}"))).collect();
    assert_eq!(h.record(&p).unwrap().roots, roots);
}

/// When room frees, the record without bundles whose keys weigh most is
/// fetched again first, whatever its earlier vote's slot; then the
/// earlier vote.
#[test]
fn the_heaviest_record_is_fetched_again_first() {
    let mut h = Hold::new(Cfg { max_bundles: 2, ..Cfg::default() });
    add(&mut h, variant(pr(1), named("light-early"), weights(&[("a", 1)]), 1));
    add(&mut h, variant(pr(3), named("heavy-late"), weights(&[("b", 7)]), 9));
    add(&mut h, variant(pr(5), named("light-late"), weights(&[("c", 1)]), 5));
    add(&mut h, variant(pr(7), named("top"), weights(&[("d", 50)]), 1));
    add(&mut h, variant(pr(9), named("top2"), weights(&[("e", 40)]), 1));
    assert!([pr(1), pr(3), pr(5)].iter().all(|p| h.record(p).unwrap().held.is_empty()), "let go for room");
    let fx = h.apply(Event::Head { first_day: 0, proven: vec![pr(7), pr(9)] });
    let refetched: Vec<Pair> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Refetch { pair, .. } => Some(*pair),
            _ => None,
        })
        .collect();
    assert_eq!(refetched, vec![pr(3), pr(1)], "the heaviest, then the earlier vote");
}

/// The marked set (8.8 with fix8c's U1): a pair re-proving key a, whose
/// other vote's roster list carries a new key of a's account, marks that
/// key, though its proven keys add nothing and it keeps no record.
#[test]
fn a_variant_that_proves_nothing_new_still_marks_its_accounts_keys() {
    let mut h = Hold::new(Cfg::default());
    let first = Variant { marks: [kk("a"), kk("b")].into(), ..variant(pr(1), named("r1"), weights(&[("a", 5)]), 1) };
    let (s, fx) = add(&mut h, first);
    assert_eq!(s, Status::Held);
    assert!(fx.contains(&Effect::Union { day: 0, keys: vec![kk("a"), kk("b")] }), "{fx:?}");
    let again =
        Variant { marks: [kk("a"), kk("b"), kk("c")].into(), ..variant(pr(3), named("r2"), weights(&[("a", 5)]), 1) };
    let (s, fx) = add(&mut h, again);
    assert_eq!(s, Status::Union, "no record: its proven key adds nothing");
    assert!(h.record(&pr(3)).is_none());
    assert!(fx.contains(&Effect::Union { day: 0, keys: vec![kk("c")] }), "{fx:?}");
    assert_eq!(h.proven(0), vec![kk("a")], "the proven union, for the records' rules");
    assert_eq!(h.marks()[&0], [kk("a"), kk("b"), kk("c")].into(), "the marked set");
}

/// A day leaves the window on the clock: the shell sends Head at each
/// day's first slot, so with no new block in a stall day 3's union and
/// marks still end when day 4 is the window's first.
#[test]
fn a_day_leaves_the_window_on_the_clock_with_no_new_head() {
    let mut h = Hold::new(Cfg::default());
    add(&mut h, Variant { early_day: 3, day: 3, ..variant(pr(1), named("r1"), weights(&[("a", 5)]), 1) });
    let fx = h.apply(Event::Head { first_day: 3, proven: vec![] });
    assert!(!fx.iter().any(|e| matches!(e, Effect::UnionOut { .. })), "{fx:?}");
    let fx = h.apply(Event::Head { first_day: 4, proven: vec![] });
    assert!(fx.contains(&Effect::UnionOut { day: 3 }), "{fx:?}");
    assert!(h.marks().is_empty() && h.days().is_empty());
}
