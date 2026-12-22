//! The TDH day bridge's derivation (engine::daily::derive): day N's
//! TDH_DAILY_APPLY and its four lists from what the daily path computed,
//! P61 5.3 and the pair and actor derivation written for 5.3
//! and 5.7. Each test names its rule. Where P61 has a vector the test
//! replays it (vectors/spec/p61-5.3-tdh-lists.json); the rest are written
//! from the text.

use chain_exec::tdh::{self, Actor, TdhLeaf};
use chain_node::engine::daily::derive::{
    actor_list, own_day, own_day_on, pair_list, ranked_tdh, tdh_of_rank, Computed, DeriveError, DevnetTdh, Prev,
};
use chain_tx::testing::Wallet;
use commit::tdh::{build_export, rule_id, CycleHeader, Export, Sinks};
use serde_json::Value;
use tdh_core::consolidation::{kept_events, DelegationEvent, EventKind};
use tdh_core::registry::{Registry, ALL_COLLECTIONS};
use tdh_core::snapshot::{compute, CycleInput};
use tdh_core::types::Address;

const DAY: u32 = 20_771;
const CUTOFF: u64 = 23_020_771;
const CUTOFF_TS: u64 = 1_794_614_387;
const PREV_CUTOFF: u64 = 23_013_571;

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("c1-tdh-bridge-{i}").as_bytes()).address()
}

fn hex20(s: &str) -> [u8; 20] {
    let b = hex32ish(s);
    b.try_into().expect("20 bytes")
}

fn hex32(s: &str) -> [u8; 32] {
    hex32ish(s).try_into().expect("32 bytes")
}

fn hex32ish(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex")).collect()
}

/// A kept event under `Registry::v1_0()`: the consolidation use case, the
/// all-collections address, a timestamp before the cutoff.
fn ev(reg: &Registry, block: u64, log: u64, kind: EventKind, w1: [u8; 20], w2: [u8; 20]) -> DelegationEvent {
    DelegationEvent {
        position: (block, 0, log),
        kind,
        w1: Address(w1),
        w2: Address(w2),
        collection: ALL_COLLECTIONS,
        use_case: reg.consolidation_use_case,
        timestamp: Some(CUTOFF_TS - 1_000),
    }
}

use EventKind::{Register as Reg, Revoke as Rev};

fn kept(reg: &Registry, events: &[DelegationEvent]) -> Vec<DelegationEvent> {
    kept_events(events, reg, CUTOFF, CUTOFF_TS).expect("kept")
}

/// A day computed the daily path's way: tdh-core over `input`, the export
/// with the sinks kept (chain 2), and the cycle header.
fn computed_day(reg: &Registry, input: &CycleInput) -> (CycleHeader, Export) {
    let out = compute(input, reg).expect("tdh-core");
    let export = build_export(&out, reg, Sinks::Kept).expect("export");
    let rule = rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header =
        CycleHeader::new(DAY, rule, (input.cutoff_block, [7; 32], input.cutoff_timestamp), &export).expect("header");
    (header, export)
}

fn input_of(events: Vec<DelegationEvent>) -> CycleInput {
    CycleInput { cutoff_block: CUTOFF, cutoff_timestamp: CUTOFF_TS, delegation_events: events, ..CycleInput::default() }
}

fn day_of(
    reg: &Registry,
    events: Vec<DelegationEvent>,
    prev: Prev<'_>,
) -> Result<chain_node::engine::daily::OwnDay, DeriveError> {
    let input = input_of(events);
    let (header, export) = computed_day(reg, &input);
    own_day(
        &Computed {
            header: &header,
            export: &export,
            events: &input.delegation_events,
            registry: reg,
            prev_cutoff: PREV_CUTOFF,
        },
        prev,
    )
}

fn spec() -> Value {
    let path = format!("{}/vectors/spec/p61-5.3-tdh-lists.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).expect("vector file")).expect("json")
}

// ---------------------------------------------------------------- header

/// P61 5.3: the item's first twelve fields are the cycle header's, and the
/// last six are the roots and counts of the lists it carries.
#[test]
fn p61_5_3_item_is_the_cycle_header_and_the_lists_roots() {
    let reg = Registry::v1_0();
    let (a, b, c) = (w(1), w(2), w(3));
    let events = vec![
        ev(&reg, PREV_CUTOFF - 10, 0, Reg, a, b),
        ev(&reg, PREV_CUTOFF + 1, 0, Reg, b, a),
        ev(&reg, CUTOFF, 0, Rev, c, a),
    ];
    let input = input_of(events);
    let (h, export) = computed_day(&reg, &input);
    let d = own_day(
        &Computed {
            header: &h,
            export: &export,
            events: &input.delegation_events,
            registry: &reg,
            prev_cutoff: PREV_CUTOFF,
        },
        Prev::FirstDay,
    )
    .expect("day");
    let i = &d.item;
    assert_eq!(
        (i.cycle_day, i.boundary, i.tdh_rule_id, i.cutoff_number, i.cutoff_hash, i.cutoff_timestamp),
        (h.cycle_day, h.boundary, h.tdh_rule_id, h.cutoff_number, h.cutoff_hash, h.cutoff_timestamp)
    );
    assert_eq!(
        (i.wallet_root, i.wallet_count, i.identity_count, i.total_tdh, i.token_root, i.token_count),
        (h.wallet_root, h.wallet_count, h.identity_count, h.total_tdh, h.token_root, h.token_count)
    );
    let l = &d.lists;
    assert_eq!((i.changes_root, i.changes_count), (tdh::changes_root(&l.changes), l.changes.len() as u32));
    assert_eq!((i.pairs_root, i.pairs_count), (tdh::pairs_root(&l.pairs), 1));
    assert_eq!((i.actors_root, i.actors_count), (tdh::actors_root(&l.actors), 2));
}

/// P61 5.3 and P28 4.3-4.4: the wallet list is the export's leaves, and
/// chain-exec's root of it is the export tree's root the daily vote signs.
/// Replayed over the TDH v1.4 cycle vectors that hold both transfers and
/// consolidation events, the sink cases among them (burn addresses count).
#[test]
fn p61_5_3_wallet_list_is_the_export_and_roots_agree() {
    let mut leaves_seen = 0;
    let mut pairs_seen = 0;
    for name in [
        "23-identity-sums",
        "38-pairing-order",
        "47-sink-round-trip",
        "57-consolidated-sink",
        "65-registry-lists",
        "97-four-wallet-age-carry",
    ] {
        let path = format!("{}/../../vectors/tdh/{name}.json", env!("CARGO_MANIFEST_DIR"));
        let (reg, mut input) =
            tdh_core::vectors::load_cycle(std::path::Path::new(&path)).expect("format").expect("cycle");
        // The JSON vectors may leave an event's time out, which the daily
        // path's decode never does; 0 reads as before the gate's
        // activation, as a missing time does (TDH v1.4 6.3).
        for e in &mut input.delegation_events {
            e.timestamp.get_or_insert(0);
        }
        let (h, export) = computed_day(&reg, &input);
        let prev_cutoff = input.delegation_events.iter().map(|e| e.position.0).min().unwrap_or(1) - 1;
        let d = own_day(
            &Computed { header: &h, export: &export, events: &input.delegation_events, registry: &reg, prev_cutoff },
            Prev::FirstDay,
        )
        .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(d.lists.leaves.len(), export.wallet_leaves.len(), "{name}");
        for (ours, theirs) in d.lists.leaves.iter().zip(&export.wallet_leaves) {
            assert_eq!(ours.hash(), theirs.hash(), "{name}: P28 4.3's leaf, both crates");
        }
        assert_eq!(tdh::wallet_root(&d.lists.leaves), export.wallet_root, "{name}");
        assert_eq!(d.item.wallet_root, h.wallet_root, "{name}");
        leaves_seen += d.lists.leaves.len();
        pairs_seen += d.lists.pairs.len();
    }
    assert!(leaves_seen > 0 && pairs_seen > 0, "the vectors carry wallets and confirmed pairs");
}

/// A change to one header field, and the field the error names.
type Tamper = (fn(&mut CycleHeader), &'static str);

/// No day when the export doesn't match the header it came with: each
/// field the derivation checks, one at a time.
#[test]
fn an_export_unlike_its_header_gives_no_day() {
    let reg = Registry::v1_0();
    let input = input_of(vec![]);
    let (h, export) = computed_day(&reg, &input);
    let run = |h: &CycleHeader| {
        own_day(
            &Computed { header: h, export: &export, events: &[], registry: &reg, prev_cutoff: PREV_CUTOFF },
            Prev::FirstDay,
        )
    };
    assert!(run(&h).is_ok());
    let cases: [Tamper; 6] = [
        (|h| h.wallet_root[0] ^= 1, "wallet root"),
        (|h| h.wallet_count += 1, "wallet count"),
        (|h| h.token_root[0] ^= 1, "token root"),
        (|h| h.token_count += 1, "token count"),
        (|h| h.identity_count += 1, "identity count"),
        (|h| h.total_tdh += 1, "total TDH"),
    ];
    for (tamper, what) in cases {
        let mut bad = h.clone();
        tamper(&mut bad);
        assert_eq!(run(&bad).unwrap_err(), DeriveError::Export(what));
    }
}

// ---------------------------------------------------------------- pairs

/// TDH v1.4 6.2 through P61 5.3: a registration both ways is one pair,
/// (lo, hi) with lo the lower address; one way is none.
#[test]
fn p61_5_3_pairs_are_the_confirmed_rows() {
    let reg = Registry::v1_0();
    let (a, b, c) = (w(1), w(2), w(3));
    let events = [ev(&reg, 10, 0, Reg, a, b), ev(&reg, 11, 0, Reg, b, a), ev(&reg, 12, 0, Reg, a, c)];
    assert_eq!(pair_list(&kept(&reg, &events)), vec![tdh::pair(&a, &b)]);
}

/// 6.2: a revoke of a confirmed pair leaves the pair list.
#[test]
fn p61_5_3_a_revoked_pair_leaves_the_list() {
    let reg = Registry::v1_0();
    let (a, b) = (w(1), w(2));
    let events = [ev(&reg, 10, 0, Reg, a, b), ev(&reg, 11, 0, Reg, b, a), ev(&reg, 12, 0, Rev, b, a)];
    assert!(pair_list(&kept(&reg, &events)).is_empty());
}

/// P61 5.3: every confirmed pair is listed, ascending by (lo, hi), also
/// those 6.3's four-wallet limit keeps out of a cluster.
#[test]
fn p61_5_3_pairs_ascend_and_include_pairs_past_the_cluster_limit() {
    let reg = Registry::v1_0();
    let hub = w(100);
    let mut events = Vec::new();
    for i in 0..5u64 {
        let other = w(101 + i as u32);
        events.push(ev(&reg, 10 + 2 * i, 0, Reg, hub, other));
        events.push(ev(&reg, 11 + 2 * i, 0, Reg, other, hub));
    }
    let pairs = pair_list(&kept(&reg, &events));
    assert_eq!(pairs.len(), 5, "five confirmed pairs, though a cluster holds at most four wallets");
    assert!(pairs.windows(2).all(|p| p[0] < p[1]), "ascending by (lo, hi)");
    assert!(pairs.iter().all(|(lo, hi)| lo < hi));
    let input = input_of(events);
    let clusters =
        tdh_core::consolidation::ClusterMap::build(&input.delegation_events, &reg, CUTOFF, CUTOFF_TS).unwrap();
    assert!(clusters.clusters.iter().all(|c| c.len() <= 4), "the limit holds in the clusters");
}

// ---------------------------------------------------------------- actors

/// The day's events are those in blocks above B_(N-1) and at or below
/// B_N: an event in block B_(N-1) is day N - 1's.
#[test]
fn p61_5_3_actors_come_from_the_blocks_after_the_previous_cutoff() {
    let reg = Registry::v1_0();
    let (a, b, c, d) = (w(1), w(2), w(3), w(4));
    let events = [
        ev(&reg, PREV_CUTOFF, 0, Reg, a, b),
        ev(&reg, PREV_CUTOFF + 1, 0, Reg, c, b),
        ev(&reg, CUTOFF, 0, Reg, d, b),
        ev(&reg, CUTOFF + 1, 0, Reg, b, a),
    ];
    let actors = actor_list(&kept(&reg, &events), PREV_CUTOFF, CUTOFF).unwrap();
    let mut want = vec![c, d];
    want.sort_unstable();
    assert_eq!(actors.iter().map(|x| x.wallet).collect::<Vec<_>>(), want);
}

/// w1 acts; w2 doesn't. A wallet only registered toward is no actor.
#[test]
fn p61_5_3_w1_is_the_actor_and_w2_is_not() {
    let reg = Registry::v1_0();
    let (a, b) = (w(1), w(2));
    let actors = actor_list(&kept(&reg, &[ev(&reg, PREV_CUTOFF + 5, 0, Reg, a, b)]), PREV_CUTOFF, CUTOFF).unwrap();
    assert_eq!(actors, vec![Actor::new(a, &[b], &[])]);
}

/// registeredTo counts distinct wallets: a repeat counts once, and a pair
/// already confirmed is included.
#[test]
fn p61_5_3_registered_to_is_distinct_and_includes_confirmed_pairs() {
    let reg = Registry::v1_0();
    let (a, b, c) = (w(1), w(2), w(3));
    let events = [
        ev(&reg, 10, 0, Reg, a, b),
        ev(&reg, 11, 0, Reg, b, a),
        ev(&reg, PREV_CUTOFF + 1, 0, Reg, a, b),
        ev(&reg, PREV_CUTOFF + 2, 0, Reg, a, c),
        ev(&reg, PREV_CUTOFF + 3, 0, Reg, a, c),
    ];
    let actors = actor_list(&kept(&reg, &events), PREV_CUTOFF, CUTOFF).unwrap();
    assert_eq!(actors.len(), 1);
    assert_eq!(actors[0].registrations, 2);
    let mut want = vec![b, c];
    want.sort_unstable();
    assert_eq!(actors[0].registered_to, want);
}

/// A revoke of no pair still makes w1 an actor, with the wallet in
/// revokedFrom; registering toward and revoking from one wallet the same
/// day puts it in both lists.
#[test]
fn p61_5_3_revokes_and_both_lists() {
    let reg = Registry::v1_0();
    let (a, b, c) = (w(1), w(2), w(3));
    let events = [
        ev(&reg, PREV_CUTOFF + 1, 0, Rev, a, b),
        ev(&reg, PREV_CUTOFF + 2, 0, Reg, c, b),
        ev(&reg, PREV_CUTOFF + 3, 0, Rev, c, b),
    ];
    let actors = actor_list(&kept(&reg, &events), PREV_CUTOFF, CUTOFF).unwrap();
    let by = |x: [u8; 20]| actors.iter().find(|y| y.wallet == x).cloned().expect("actor");
    assert_eq!(by(a), Actor::new(a, &[], &[b]));
    assert_eq!(by(c), Actor::new(c, &[b], &[b]));
    assert!(actors.windows(2).all(|p| p[0].wallet < p[1].wallet), "ascending by wallet");
}

/// Through own_day too: an event in the day's window that 6.1 doesn't keep
/// makes no actor, so the day's actor list is that of the kept events.
#[test]
fn p61_5_3_an_unkept_event_in_the_window_is_no_actor() {
    let reg = Registry::v1_0();
    let mut other = ev(&reg, PREV_CUTOFF + 1, 0, Reg, w(1), w(2));
    other.use_case = tdh_core::bignum::U256::from_u128(1);
    let d = day_of(&reg, vec![other, ev(&reg, PREV_CUTOFF + 2, 0, Rev, w(3), w(4))], Prev::FirstDay).unwrap();
    assert_eq!(d.lists.actors, vec![Actor::new(w(3), &[], &[w(4)])]);
}

/// Only kept events count (6.1 under day N's registry): another use case,
/// a collection outside the list, a sink, or w1 = w2 makes no actor and no
/// pair.
#[test]
fn p61_5_3_only_kept_events_count() {
    let reg = Registry::v1_0();
    let (a, b) = (w(1), w(2));
    let at = PREV_CUTOFF + 1;
    let mut other_use = ev(&reg, at, 0, Reg, a, b);
    other_use.use_case = tdh_core::bignum::U256::from_u128(1);
    let mut other_collection = ev(&reg, at, 1, Reg, a, b);
    other_collection.collection = Address([0x42; 20]);
    let sink = ev(&reg, at, 2, Reg, a, reg.sinks[0].0);
    let same = ev(&reg, at, 3, Reg, a, a);
    let events = [other_use, other_collection, sink, same];
    let k = kept(&reg, &events);
    assert!(k.is_empty());
    assert!(actor_list(&k, PREV_CUTOFF, CUTOFF).unwrap().is_empty());
    assert!(pair_list(&k).is_empty());
}

/// P61 5.3: at most 16 addresses in each list, the lowest, ascending, with
/// `registrations` counting all of them.
#[test]
fn p61_5_3_seventeen_registrations_keep_the_lowest_sixteen() {
    let reg = Registry::v1_0();
    let a = w(1);
    let mut to: Vec<[u8; 20]> = (0..17).map(|i| w(200 + i)).collect();
    let events: Vec<DelegationEvent> =
        to.iter().enumerate().map(|(i, t)| ev(&reg, PREV_CUTOFF + 1 + i as u64, 0, Reg, a, *t)).collect();
    let actors = actor_list(&kept(&reg, &events), PREV_CUTOFF, CUTOFF).unwrap();
    to.sort_unstable();
    assert_eq!(actors[0].registrations, 17);
    assert_eq!(actors[0].registered_to, to[..16].to_vec());
}

/// B_(N-1) must be below B_N.
#[test]
fn the_previous_cutoff_must_be_below_the_cutoff() {
    assert_eq!(
        actor_list(&[], CUTOFF, CUTOFF).unwrap_err(),
        DeriveError::Boundary { prev_cutoff: CUTOFF, cutoff: CUTOFF }
    );
}

// ---------------------------------------------------------------- changes

/// P61 5.3: the first day applied has an empty change list, even of its
/// actors, while its actor list is computed as usual.
#[test]
fn p61_5_3_first_day_has_no_changes_but_its_actors() {
    let reg = Registry::v1_0();
    let d = day_of(&reg, vec![ev(&reg, PREV_CUTOFF + 1, 0, Reg, w(1), w(2))], Prev::FirstDay).unwrap();
    assert!(d.lists.changes.is_empty());
    assert_eq!(d.item.changes_root, tdh::changes_root(&[]));
    assert_eq!(d.lists.actors.len(), 1);
}

/// P61 5.3: from the second day applied, the change list is chain-exec's
/// `changes` over day N - 1's leaves, day N's and the actors.
#[test]
fn p61_5_3_later_days_take_the_change_list_from_the_day_before() {
    let reg = Registry::v1_0();
    let a = w(1);
    let leaf =
        |x: [u8; 20], n: u8| TdhLeaf { wallet: x, cid: [n; 32], identity_tdh: 5, wallet_tdh: 5, wallet_count: 1 };
    let mut prev = vec![leaf(a, 1), leaf(w(9), 2)];
    prev.sort_by_key(|l| l.wallet);
    let d = day_of(&reg, vec![ev(&reg, PREV_CUTOFF + 1, 0, Reg, a, w(2))], Prev::Day(&prev)).unwrap();
    let acted: Vec<[u8; 20]> = d.lists.actors.iter().map(|x| x.wallet).collect();
    assert_eq!(d.lists.changes, tdh::changes(&prev, &d.lists.leaves, &acted));
    assert!(d.lists.changes.contains(&a), "an actor with a leaf on day N - 1 is a change");
    let mut unsorted = prev.clone();
    unsorted.reverse();
    assert_eq!(day_of(&reg, vec![], Prev::Day(&unsorted)).unwrap_err(), DeriveError::Order("day N - 1's wallet list"));
}

// ---------------------------------------------------------------- input

/// TDH v1.4 6.1 and 4.2: an input the daily path refuses gives no day.
#[test]
fn a_refused_input_gives_no_day() {
    let reg = Registry::v1_0();
    let (a, b) = (w(1), w(2));
    let twice = vec![ev(&reg, PREV_CUTOFF + 1, 0, Reg, a, b), ev(&reg, PREV_CUTOFF + 1, 0, Reg, b, a)];
    let input = input_of(vec![]);
    let (h, export) = computed_day(&reg, &input);
    let run = |events: &[DelegationEvent]| {
        own_day(
            &Computed { header: &h, export: &export, events, registry: &reg, prev_cutoff: PREV_CUTOFF },
            Prev::FirstDay,
        )
    };
    assert!(matches!(run(&twice), Err(DeriveError::Input(_))));
    let mut late = ev(&reg, PREV_CUTOFF + 1, 0, Reg, a, b);
    late.timestamp = Some(CUTOFF_TS + 1);
    assert!(matches!(run(&[late]), Err(DeriveError::Input(_))));
    // P61 5.7: an event without a timestamp is refused, kept or not.
    let mut unstamped = ev(&reg, PREV_CUTOFF + 1, 0, Reg, a, b);
    unstamped.timestamp = None;
    assert!(matches!(run(&[unstamped.clone()]), Err(DeriveError::Input(_))));
    unstamped.use_case = tdh_core::bignum::U256::from_u128(1);
    assert!(matches!(run(&[unstamped]), Err(DeriveError::Input(_))));
}

// ---------------------------------------------------------------- P61's vectors

/// P61 5.3's splitRule.lists vector: events that give its pairs
/// and actors give its roots, and the empty lists give emptyRoots.
#[test]
fn p61_5_3_split_rule_lists_vector() {
    let v = spec();
    let l = &v["splitRuleLists"];
    let reg = Registry::v1_0();
    let mut events = Vec::new();
    let mut block = 10;
    let mut push = |kind, x: [u8; 20], y: [u8; 20]| {
        events.push(ev(&reg, block, 0, kind, x, y));
        block += 1;
    };
    for p in l["pairs"].as_array().unwrap() {
        let (lo, hi) = (hex20(p["lo"].as_str().unwrap()), hex20(p["hi"].as_str().unwrap()));
        push(Reg, lo, hi);
        push(Reg, hi, lo);
    }
    let mut block = PREV_CUTOFF + 1;
    for a in l["actors"].as_array().unwrap() {
        let me = hex20(a["address"].as_str().unwrap());
        let to: Vec<[u8; 20]> =
            a["registeredTo"].as_array().unwrap().iter().map(|x| hex20(x.as_str().unwrap())).collect();
        let n = a["registrations"].as_u64().unwrap() as usize;
        // registrations past the listed sixteen go to higher addresses.
        let mut all = to.clone();
        for i in to.len()..n {
            let mut extra = [0xff; 20];
            extra[19] = i as u8;
            all.push(extra);
        }
        for t in all {
            events.push(ev(&reg, block, 0, Reg, me, t));
            block += 1;
        }
        for f in a["revokedFrom"].as_array().unwrap() {
            events.push(ev(&reg, block, 0, Rev, me, hex20(f.as_str().unwrap())));
            block += 1;
        }
    }
    let k = kept(&reg, &events);
    let pairs = pair_list(&k);
    let actors = actor_list(&k, PREV_CUTOFF, CUTOFF).unwrap();
    let roots = &l["roots"];
    assert_eq!(tdh::pairs_root(&pairs), hex32(roots["pairsRoot"].as_str().unwrap()));
    assert_eq!(pairs.len() as u64, roots["pairsCount"].as_u64().unwrap());
    assert_eq!(tdh::actors_root(&actors), hex32(roots["actorsRoot"].as_str().unwrap()));
    assert_eq!(actors.len() as u64, roots["actorsCount"].as_u64().unwrap());
    for (ours, theirs) in actors.iter().zip(l["actors"].as_array().unwrap()) {
        assert_eq!(ours.hash(), hex32(theirs["leaf"].as_str().unwrap()));
    }
    let empty = &l["emptyRoots"];
    assert_eq!(tdh::pairs_root(&pair_list(&[])), hex32(empty["pairs"].as_str().unwrap()));
    assert_eq!(
        tdh::actors_root(&actor_list(&[], PREV_CUTOFF, CUTOFF).unwrap()),
        hex32(empty["actors"].as_str().unwrap())
    );
}

/// P61 5.3's tdhDailyApply vector: the item made from its header encodes to
/// the vector's SystemItem bytes.
#[test]
fn p61_5_3_tdh_daily_apply_vector() {
    let v = spec();
    let t = &v["tdhDailyApply"];
    let h = &t["header"];
    let n = |k: &str| h[k].as_u64().unwrap();
    let b = |k: &str| hex32(h[k].as_str().unwrap());
    let item = chain_exec::daily::TdhDailyApply {
        cycle_day: n("cycleDay") as u32,
        boundary: n("boundary"),
        tdh_rule_id: b("tdhRuleId"),
        cutoff_number: n("cutoffNumber"),
        cutoff_hash: b("cutoffHash"),
        cutoff_timestamp: n("cutoffTimestamp"),
        wallet_root: b("walletRoot"),
        wallet_count: n("walletCount") as u32,
        identity_count: n("identityCount") as u32,
        total_tdh: n("totalTDH"),
        token_root: b("tokenRoot"),
        token_count: n("tokenCount") as u32,
        changes_root: b("changesRoot"),
        changes_count: n("changesCount") as u32,
        pairs_root: b("pairsRoot"),
        pairs_count: n("pairsCount") as u32,
        actors_root: b("actorsRoot"),
        actors_count: n("actorsCount") as u32,
    };
    assert_eq!(item.system_item(), hex32ish(t["systemItem"].as_str().unwrap()));
    // Its change, pair and actor roots are those of empty lists, as a
    // first day with no consolidation events gives.
    assert_eq!(item.changes_root, tdh::changes_root(&[]));
    assert_eq!(item.pairs_root, tdh::pairs_root(&pair_list(&[])));
    assert_eq!(item.actors_root, tdh::actors_root(&[]));
}

// ---------------------------------------------------------------- devnet

/// A day of `name`'s TDH vector, computed the daily path's way, and its
/// previous cutoff.
fn vector_day(name: &str) -> (Registry, CycleInput, CycleHeader, Export, u64) {
    let path = format!("{}/../../vectors/tdh/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let (reg, mut input) = tdh_core::vectors::load_cycle(std::path::Path::new(&path)).expect("format").expect("cycle");
    for e in &mut input.delegation_events {
        e.timestamp.get_or_insert(0);
    }
    let (h, export) = computed_day(&reg, &input);
    let prev_cutoff = input.delegation_events.iter().map(|e| e.position.0).min().unwrap_or(1) - 1;
    (reg, input, h, export, prev_cutoff)
}

fn cid_of(ws: &[[u8; 20]]) -> [u8; 32] {
    let mut ws = ws.to_vec();
    ws.sort_unstable();
    commit::tdh::cid(&ws.iter().map(|w| Address(*w)).collect::<Vec<_>>()).unwrap()
}

/// A devnet's chain weighs its test identities as its daily side does
/// (node's `devnet::proxy_weights`, by the same `ranked_tdh`): the wallet
/// list is each test identity's wallets at the identity TDH of its rank in
/// the day's export, its lowest wallet holding the cluster's TDH; a rank
/// past the identities with TDH weighs 0 and is still listed, its cluster
/// whole. The item's wallet root, wallet count, identity count and total
/// TDH are that list's, the rest the header's and the lists' as on any
/// network; the export is still checked against the header first. Off a
/// devnet the day is as before.
#[test]
fn a_devnets_wallet_list_gives_each_test_identity_its_ranks_tdh() {
    let (reg, input, h, export, prev_cutoff) = vector_day("23-identity-sums");
    let c = Computed { header: &h, export: &export, events: &input.delegation_events, registry: &reg, prev_cutoff };
    let ranked = ranked_tdh(&export.identity_tdh);
    assert!(ranked.len() >= 2 && ranked[0] >= ranked[1], "the vector has two identities with TDH: {ranked:?}");
    let (first, second) = (ranked[0], ranked[1]);
    // Identity 0: one wallet, rank 2. Identity 1: two wallets, rank 1.
    // Identity 2: a rank past them all.
    let (a, b1, b2, z) = ([0x0a; 20], [0x0b; 20], [0x01; 20], [0x0c; 20]);
    let devnet = DevnetTdh::new(vec![(vec![a], 2), (vec![b1, b2], 1), (vec![z], 999)]).unwrap();
    let d = own_day_on(&c, Prev::FirstDay, Some(&devnet)).expect("day");
    let want = vec![
        TdhLeaf { wallet: b2, cid: cid_of(&[b1, b2]), identity_tdh: first, wallet_tdh: first, wallet_count: 2 },
        TdhLeaf { wallet: a, cid: cid_of(&[a]), identity_tdh: second, wallet_tdh: second, wallet_count: 1 },
        TdhLeaf { wallet: b1, cid: cid_of(&[b1, b2]), identity_tdh: first, wallet_tdh: 0, wallet_count: 2 },
        TdhLeaf { wallet: z, cid: cid_of(&[z]), identity_tdh: 0, wallet_tdh: 0, wallet_count: 1 },
    ];
    assert_eq!(d.lists.leaves, want, "the test wallets, ascending, at their ranks' TDH");
    let i = &d.item;
    assert_eq!((i.wallet_root, i.wallet_count), (tdh::wallet_root(&want), 4));
    assert_eq!((i.identity_count, i.total_tdh), (3, first + second));
    assert_eq!((i.cycle_day, i.cutoff_number, i.token_root), (h.cycle_day, h.cutoff_number, h.token_root));
    let plain = own_day(&c, Prev::FirstDay).expect("day");
    assert_eq!((plain.item.pairs_root, plain.item.actors_root), (i.pairs_root, i.actors_root), "the same events");
    assert_eq!(plain.item.wallet_root, h.wallet_root, "off a devnet, the header's");
    // The next day reads the devnet's list of the day before: the same
    // clusters, whatever their TDH, are no change.
    let next = own_day_on(&c, Prev::Day(&want), Some(&devnet)).expect("day");
    // The replay's actors have no leaf in the devnet's list, and no test
    // cluster moved: no change.
    assert!(!next.lists.actors.is_empty(), "the vector's day has actors");
    assert!(next.lists.changes.is_empty(), "{:?}", next.lists.changes);
    let poorer: Vec<TdhLeaf> = want.iter().map(|l| TdhLeaf { identity_tdh: 1, wallet_tdh: 1, ..*l }).collect();
    let again = own_day_on(&c, Prev::Day(&poorer), Some(&devnet)).expect("day");
    assert_eq!(again.lists.changes, next.lists.changes, "a TDH change alone moves no cluster");
    // The export is checked against the header first, devnet or not.
    let mut bad = h.clone();
    bad.wallet_count += 1;
    let c2 = Computed { header: &bad, ..c };
    assert_eq!(own_day_on(&c2, Prev::FirstDay, Some(&devnet)).unwrap_err(), DeriveError::Export("wallet count"));
}

/// The ranking the daily side and the chain share: most TDH first,
/// identities with none left out; a shared rank weighs the same, rank 0
/// and a rank past them 0. The genesis's own limits hold: one to four
/// wallets, none in two identities.
#[test]
fn a_devnets_ranks_leave_out_identities_with_no_tdh_and_two_identities_may_share_one() {
    let tdh: std::collections::BTreeMap<[u8; 32], u64> =
        [([3; 32], 900), ([2; 32], 900), ([1; 32], 500), ([4; 32], 0)].into_iter().collect();
    assert_eq!(ranked_tdh(&tdh), vec![900, 900, 500]);
    assert_eq!((tdh_of_rank(&[7, 5], 0), tdh_of_rank(&[7, 5], 2), tdh_of_rank(&[7, 5], 3)), (0, 5, 0));
    let (_, _, _, mut export, _) = vector_day("23-identity-sums");
    export.identity_tdh = tdh;
    let devnet = DevnetTdh::new(vec![(vec![[0x0a; 20]], 3), (vec![[0x0b; 20]], 3)]).unwrap();
    let ours: Vec<u64> = devnet
        .leaves(&export)
        .iter()
        .filter(|x| x.wallet == [0x0a; 20] || x.wallet == [0x0b; 20])
        .map(|x| x.identity_tdh)
        .collect();
    assert_eq!(ours, vec![500, 500], "a shared rank");
    assert!(DevnetTdh::new(vec![(vec![[0x0a; 20]], 1), (vec![[0x0a; 20], [0x0b; 20]], 2)]).is_err(), "a wallet twice");
    assert!(DevnetTdh::new(vec![(vec![], 1)]).is_err(), "no wallet");
    assert!(DevnetTdh::new(vec![((1..=5u8).map(|i| [i; 20]).collect(), 1)]).is_err(), "five wallets");
}

/// The burn addresses stay: TDH counts them everywhere. An export kept
/// with its sinks (chain 2's) lists them outside `identity_tdh`, and the
/// devnet's list keeps their leaves as they are, their TDH in the total.
#[test]
fn a_devnets_wallet_list_keeps_the_burn_addresses() {
    let (reg, input, h, export, prev_cutoff) = vector_day("47-sink-round-trip");
    let sinks: Vec<TdhLeaf> = export
        .wallet_leaves
        .iter()
        .filter(|l| !export.identity_tdh.contains_key(&l.cid))
        .map(|l| TdhLeaf {
            wallet: l.wallet.0,
            cid: l.cid,
            identity_tdh: l.identity_tdh,
            wallet_tdh: l.wallet_tdh,
            wallet_count: l.wallet_count,
        })
        .collect();
    assert!(!sinks.is_empty(), "the vector keeps a burn address's leaf");
    let c = Computed { header: &h, export: &export, events: &input.delegation_events, registry: &reg, prev_cutoff };
    let devnet = DevnetTdh::new(vec![(vec![[0x0a; 20]], 1)]).unwrap();
    let d = own_day_on(&c, Prev::FirstDay, Some(&devnet)).expect("day");
    for s in &sinks {
        assert!(d.lists.leaves.contains(s), "the burn address's leaf as it was");
    }
    let total: u64 = d.lists.leaves.iter().map(|l| l.wallet_tdh).sum();
    assert_eq!(d.item.total_tdh, total);
    assert!(total >= sinks.iter().map(|l| l.wallet_tdh).sum::<u64>());
}
