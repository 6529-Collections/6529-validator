//! CHAIN-SPEC 8.9's gap vectors through slot
//! processing.
//!
//! `gapLog` through slot processing:
//! the genesis world on the logs' clock, blocks 1 to 5 with the log's
//! VOTES items, then no block until slot 12, a gap of six slots across a
//! day boundary and a schedule entry (from slot 8, day N0 + 2's start,
//! `minVoteWeight` 60). Each block's root, registration root, proposer,
//! slot weights, checkpoints, epoch processing and Finality are the
//! log's. Block 12's slot processing then gives, as the log does:
//! - the slot weights of slots 6 to 12: those of the gap's first and last
//!   epochs drawn slot by slot, and each whole epoch between them added at
//!   once, its W equal to the log's W_s of its slots summed (8.2);
//! - both fixes, each under the rule values in force at its fix slot: N0 +
//!   2's at slot 6 under entry 0, all 12 keys and W 998, and N0 + 3's at
//!   slot 10 under the entry from slot 8, whose `minVoteWeight` of 60
//!   gives an account a seat per 60 of its weight, its weight to its keys
//!   of the largest share, and leaves out a slice below 60: 8 keys and W
//!   860 (draft A's admission by seats);
//! - the proposer, drawn from the running mix, since no block has passed
//!   epoch 2 (the log's `proposerSeedMixRecord`, RandaoState);
//! - Checkpoint[5] alone, epochs 3 and 4 below the retention floor, and
//!   the epoch processing of epochs 3 to 6;
//! - day N0's settle start: its vote total, keys and slots.
//!
//! `gapShortcut` (8.1's exact shortcut, 8.9): each case's gap block's slot
//! processing by the full fix and by the shortcut on two copies of one
//! world, every fix's Roster record, the roster lists and both trees the
//! same both ways, and the fixes, those the shortcut took, the roster
//! roots and the registration root the vector's. `seats` is the
//! reviewer's case; `random`'s 24 worlds are drawn as the reference draws
//! them, from Python's `random.Random(6529)` (`PyRandom`), each case's gap
//! length and change slot checking the draws.

mod common;
#[path = "common/py_random.rs"]
mod py_random;
#[path = "common/world.rs"]
mod world;

use py_random::PyRandom;

use chain_tx::hash::{unhex, unhex32, B32};
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value as Json;
use world::*;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

/// The reference's account lists: (wallet label, keys, weight).
type Accounts = Vec<(String, Vec<(usize, u16)>, u64)>;

/// A roster fix as the log compares it: day, rosterRoot, W, X, F, keys.
type FixRow = (u64, B32, u64, u64, u64, u32);

/// A day's Roster record as gapRecovery gives it: the day, W, X, F, flags
/// and keys.
type DayRow = (String, (u64, u64, u64, u8, u32));

/// The genesis world's seven accounts (the reference's GENESIS).
fn genesis() -> Accounts {
    vec![
        ("g1".into(), vec![(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2".into(), vec![(3, 1), (4, 1)], 200),
        ("g3".into(), vec![(5, 1), (6, 3)], 150),
        ("g4".into(), vec![(7, 1)], 150),
        ("g5".into(), vec![(8, 1), (9, 1)], 100),
        ("g6".into(), vec![(10, 1)], 100),
        ("g7".into(), vec![(11, 1)], 100),
    ]
}

fn finality_of(v: &Json) -> chain_exec::consensus::ffg::Finality {
    let cp = |c: &Json| chain_tx::consensus::ChainCheckpoint { epoch: n(&c["epoch"]), root: b32(&c["root"]) };
    chain_exec::consensus::ffg::Finality {
        bits: n(&v["bits"]) as u8,
        prev_justified: cp(&v["prevJustified"]),
        curr_justified: cp(&v["currJustified"]),
        finalized: cp(&v["finalized"]),
        prev_target_weight: n(&v["prevTargetWeight"]),
        curr_target_weight: n(&v["currTargetWeight"]),
        oldest_epoch: n(&v["oldestEpoch"]),
    }
}

#[test]
fn the_gap_log_through_slot_processing() {
    let v = vectors();
    let g = &v["8"]["gapLog"];
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    // The log's schedule: entry 0 at T0, and from slot 8 the same values
    // with minVoteWeight 60.
    let rules = log_rules(nid);
    let entries: Vec<Entry> = g["schedule"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let r = chain_tx::rules::Rules { min_vote_weight: n(&e["minVoteWeight"]), ..rules.clone() };
            Entry::new(1, r.params(), n(&e["activationSlot"]), n(&e["activationTimeMs"]))
        })
        .collect();
    assert_eq!(entries.len(), 2);
    let sched = Schedule::new_l(entries, nid);
    assert_eq!(sched.check(), Vec::<String>::new());
    w.sched = std::rc::Rc::new(sched);
    let log = g["log"].as_array().unwrap();
    assert_eq!(log.iter().map(|e| n(&e["slot"])).collect::<Vec<_>>(), [1, 2, 3, 4, 5, 12]);
    let mut last = None;
    for e in log {
        let (slot, label) = (n(&e["slot"]), e["label"].as_str().unwrap());
        let items: Vec<chain_tx::consensus::VoteItem> = e["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| chain_tx::consensus::VoteItem::decode(&unhex(i.as_str().unwrap()).unwrap()).unwrap())
            .collect();
        // The proposer's seed (8.2): genesisMix for epochs 0 and 1, else
        // RandaoMix[e - 2], or RandaoState's running mix while e - 2 is
        // past the parent's lastEpoch.
        let st = chain_exec::typed::get::<chain_exec::typed::RandaoState, _>(&w.s, &chain_state::keys::randao_state())
            .unwrap();
        let e_now = w.sched.epoch(slot).unwrap();
        let seed = if e_now < 2 {
            "genesisMix"
        } else if e_now - 2 > st.last_epoch {
            "RandaoState"
        } else {
            "RandaoMix"
        };
        let b = w.block(slot, &items, &[], &[], label);
        assert_eq!(b.root, b32(&e["root"]), "{label}: its root");
        let cps: Vec<u64> = e["checkpoints"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(b.checkpoints, cps, "{label}: the checkpoints written");
        if let Some(r) = e.get("proposerSeedMixRecord") {
            assert_eq!(seed, r.as_str().unwrap(), "{label}: the proposer's seed");
        }
        assert_eq!(w.s.roots().1, b32(&e["registrationRoot"]), "{label}: the registration root");
        let p = &e["proposer"];
        assert_eq!((u64::from(b.proposer_index), b.proposer.key_id), (n(&p["index"]), b32(&p["keyId"])), "{label}");
        // The log gives each slot's W_s. Slot processing draws committees
        // for the slots of the gap's first and last epochs alone, and adds
        // a whole epoch between them at once (8.2): its slots' W_s, which
        // sum to its day's W.
        let weights: Vec<(u64, u64)> =
            e["slotWeights"].as_array().unwrap().iter().map(|x| (n(&x[0]), n(&x[1]))).collect();
        let whole: Vec<u64> = b.whole.iter().map(|x| x.0).collect();
        let epoch_of = |s: u64| s / u64::from(rules.slots_per_epoch);
        let drawn: Vec<(u64, u64)> = weights.iter().copied().filter(|(s, _)| !whole.contains(&epoch_of(*s))).collect();
        assert_eq!(b.weights, drawn, "{label}: the slot weights drawn");
        for (e, sum) in &b.whole {
            let want: u64 = weights.iter().filter(|(s, _)| epoch_of(*s) == *e).map(|x| x.1).sum();
            assert_eq!(*sum, want, "{label}: whole epoch {e}");
        }
        let epochs: Vec<u64> = e["epochs"].as_array().unwrap().iter().map(|x| n(&x["epoch"])).collect();
        assert_eq!(b.epochs.iter().map(|x| x.0).collect::<Vec<_>>(), epochs, "{label}: epoch processing");
        assert_eq!(b.finality, finality_of(&e["finality"]), "{label}: Finality");
        let fixes: Vec<FixRow> = b
            .fixes
            .iter()
            .map(|f| (u64::from(f.day), f.record.roster_root, f.record.w, f.record.x, f.record.f, f.record.keys))
            .collect();
        let want: Vec<FixRow> = e.get("fixes").map_or(vec![], |x| {
            x.as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    let r = &f["record"];
                    (n(&f["day"]), b32(&r["rosterRoot"]), n(&r["W"]), n(&r["X"]), n(&r["F"]), n(&r["keys"]) as u32)
                })
                .collect()
        });
        assert_eq!(fixes, want, "{label}: the fixes");
        match (&b.system.settle.start, e.get("settleStart")) {
            (Some(st), Some(x)) => assert_eq!(
                (u64::from(st.day), st.vote_total, st.keys, st.slots),
                (n(&x["day"]), u128::from(n(&x["voteTotal"])), n(&x["keys"]) as u32, u128::from(n(&x["slots"]))),
                "{label}: the settle's start"
            ),
            (None, None) => {}
            (got, want) => panic!("{label}: the settle's start {got:?}, the log's {want:?}"),
        }
        last = Some(b);
    }
    // Block 12: the gap's seven slot weights, both fixes under their two
    // entries, and Checkpoint[5] alone.
    let b12 = last.unwrap();
    let mut slots: Vec<u64> = b12.weights.iter().map(|x| x.0).collect();
    for (e, _) in &b12.whole {
        let per = u64::from(rules.slots_per_epoch);
        slots.extend(e * per..(e + 1) * per);
    }
    slots.sort_unstable();
    assert_eq!(slots, (6..=12).collect::<Vec<_>>(), "every slot of the gap weighed, drawn or whole");
    let fixed: Vec<(u32, u64, u32)> = b12.fixes.iter().map(|f| (f.day, f.record.w, f.record.keys)).collect();
    assert_eq!(fixed, [(N0 + 2, 998, 12), (N0 + 3, 860, 8)]);
    assert_eq!(b12.epochs.iter().map(|x| x.0).collect::<Vec<_>>(), [3, 4, 5, 6]);
    assert_eq!(b12.checkpoints, [5]);
    let st = b12.system.settle.start.as_ref().expect("day N0's settle starts in block 12");
    assert_eq!((st.day, st.vote_total), (N0, 1_559));
}

const PY_WORDS: [u32; 5] = [3_861_725_000, 3_065_507_768, 3_394_014_628, 3_382_290_119, 611_499_698];
const PY_INTS: [u64; 5] = [11, 7, 11, 9, 14];

#[test]
fn py_random_draws_as_cpython() {
    // CPython 3.12: random.Random(6529).getrandbits(32) five times, and
    // [r.randint(3, 14) for _ in range(5)] after them.
    let mut r = PyRandom::new(6529);
    let words: Vec<u32> = (0..5).map(|_| r.next_u32()).collect();
    let ints: Vec<u64> = (0..5).map(|_| r.randint(3, 14)).collect();
    assert_eq!(words, PY_WORDS);
    assert_eq!(ints, PY_INTS);
}

/// One gap block's slot processing both ways (the reference's
/// `gap_shortcut_diff`): what the vector gives of it.
#[derive(Debug, PartialEq, Eq)]
struct ShortcutDiff {
    fixes: usize,
    settled: usize,
    registration_root: B32,
    roster_roots: Vec<B32>,
}

/// Slot processing from `w`'s head to `slot` under `sched` three ways,
/// each on its own copy of `w`: every fix in full from state
/// (`Later::FULL`), the later fixes from the block's reads in memory
/// (`Later::MEMORY`), and the exact shortcut whenever it holds, else from
/// memory (`Later::FAST`). Every fix's day, Roster record, list, work and
/// retention, and both trees, must be the same every way, the shortcut's
/// work aside (`Fixed::work`).
fn shortcut_diff(w: &World, sched: &Schedule, slot: u64, at: &str) -> ShortcutDiff {
    use chain_exec::consensus::slot::{self, Committed, Later};
    let run = |later: Later| {
        let parent = w.s.copy_full();
        let mut s = w.s.copy_full();
        let store = common::OneFork::new(&w.rosters, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(slot, w.head, sched, &committed, &chain_exec::settle::EveryHolder);
        // The gap block is the chain's next; no entry here changes the
        // currency, so its height names no switch.
        let ran = slot::run_with(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, w.height + 1).unwrap();
        (s, ran)
    };
    let (sa, a) = run(Later::FULL);
    let (sm, m) = run(Later::MEMORY);
    let (sb, b) = run(Later::FAST);
    assert!(a.fixes.iter().chain(&m.fixes).all(|f| !f.settled), "{at}: the full fix takes no shortcut");
    assert_eq!(a.fixes, m.fixes, "{at}: the fixes from memory are the full fixes, their work too");
    assert_eq!(sa.roots(), sm.roots(), "{at}: the trees from memory");
    let rows =
        |r: &slot::SlotRan| r.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect::<Vec<_>>();
    assert_eq!(rows(&a), rows(&b), "{at}: the records and lists");
    assert_eq!(
        a.fixes.iter().map(|f| f.dropped.clone()).collect::<Vec<_>>(),
        b.fixes.iter().map(|f| f.dropped.clone()).collect::<Vec<_>>(),
        "{at}: the retention"
    );
    assert_eq!(sa.roots(), sb.roots(), "{at}: the trees");
    ShortcutDiff {
        fixes: a.fixes.len(),
        settled: b.fixes.iter().filter(|f| f.settled).count(),
        registration_root: sa.roots().1,
        roster_roots: a.fixes.iter().map(|f| f.record.roster_root).collect(),
    }
}

fn diff_of(v: &Json) -> ShortcutDiff {
    ShortcutDiff {
        fixes: n(&v["fixes"]) as usize,
        settled: n(&v["settled"]) as usize,
        registration_root: b32(&v["registrationRoot"]),
        roster_roots: v["rosterRoots"].as_array().unwrap().iter().map(b32).collect(),
    }
}

/// The reference's `gap_shortcut_vectors` world: the genesis world, TDH
/// day N0 of `weights` (wallet label, TDH), r0 to r4 each listing key 12
/// + i when its TDH is above 0, and the scan run.
fn shortcut_world(nid: B32, weights: &[(String, u64)]) -> World {
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let tdh: Vec<([u8; 20], u64)> = weights.iter().map(|(l, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    for i in 0..5usize {
        let lab = format!("r{i}");
        if weights.iter().any(|(l, x)| *l == lab && *x > 0) {
            let it = w.auth(&lab, &[(12 + i, 1)], [0; 32], 1);
            w.apply_auth(1, &it).unwrap();
        }
    }
    w.roster_scan(1_000_000_000);
    w
}

/// The world's rules with `maxRosterKeys` and `minVoteWeight` set as the
/// reference's patch sets them: `before` up to `change`, `after` from it.
/// The reference patches the values alone, keeping the clock and epochs;
/// a schedule entry starts a new epoch where it activates, so the second
/// entry activates at the first epoch start at or after `change`. Only a
/// fix reads the two values, and a fix runs at an epoch's first slot, so
/// every fix reads what the reference's does.
fn patched(nid: B32, before: (u16, u64), after: Option<(u64, (u16, u64))>) -> Schedule {
    let base = log_rules(nid);
    let with = |(k, m): (u16, u64)| chain_tx::rules::Rules { max_roster_keys: k, min_vote_weight: m, ..base.clone() };
    let mut entries = vec![Entry::new(1, with(before).params(), 0, T0)];
    if let Some((change, x)) = after {
        let per = u64::from(base.slots_per_epoch);
        let at = change.div_ceil(per) * per;
        entries.push(Entry::new(1, with(x).params(), at, T0 + at * u64::from(base.slot_ms)));
    }
    Schedule::new_l(entries, nid)
}

#[test]
fn the_gap_shortcut_vectors() {
    use chain_exec::typed::{self, Incident, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["gapShortcut"];
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let labels: Vec<String> = genesis().iter().map(|a| a.0.clone()).collect();
    let rs: Vec<String> = (0..5).map(|i| format!("r{i}")).collect();
    // `seats`: minVoteWeight 50 and a roster of 12. g3's slice of 37 is
    // below 50, so the first fix grants it 2 seats and keeps 1 entry; the
    // second gives the freed seat to r0; the shortcut runs from the fourth.
    let mut seats: Vec<(String, u64)> = genesis().iter().map(|a| (a.0.clone(), a.2)).collect();
    seats.push(("r0".into(), 160));
    seats.extend((1..5).map(|i| (format!("r{i}"), 0)));
    let w = shortcut_world(nid, &seats);
    let got = shortcut_diff(&w, &patched(nid, (12, 50), None), 24, "seats");
    assert_eq!(got, diff_of(&x["seats"]), "seats");
    assert_eq!((got.fixes, got.settled), (6, 3));
    // `random`: the reference's draws, in its order.
    let cases = x["random"].as_array().unwrap();
    assert_eq!(cases.len(), 24);
    let mut rng = PyRandom::new(6529);
    let (mut settled, mut partial) = (0, false);
    for (i, c) in cases.iter().enumerate() {
        let at = format!("random {i}");
        let mut weights: Vec<(String, u64)> =
            labels.iter().chain(&rs).map(|l| (l.clone(), rng.choice(&[0, 40, 90, 150, 300, 1_000]))).collect();
        weights[0].1 = 1_000;
        let mut w = shortcut_world(nid, &weights);
        let days = rng.randint(3, 14);
        let slot = 4 * days + rng.choice(&[0, 2]);
        let lease = w.rules_at(0).lease_ms;
        let idx: Vec<usize> = (0..labels.len()).collect();
        for j in rng.sample(&idx, 3) {
            let a = account(&labels[j]);
            let k = chain_state::keys::validator_auth(&a);
            let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
            let edge = rng.choice(&[-1i64, 0, 1]);
            let t = (T0 - lease).checked_add_signed(edge).unwrap();
            let last = rng.choice(&[0, t]);
            typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: t, last_vote_ms: last, ..va }).unwrap();
            w.refresh(&[a]);
        }
        for j in rng.sample(&idx, 2) {
            let k = chain_state::keys::incident(&account(&labels[j]));
            let rec = typed::get::<Incident, _>(&w.s, &k).unwrap();
            let until = N0 + rng.randint(0, days) as u32;
            typed::put(&mut w.s, &k, &Incident { excluded_until_day: until, ..rec }).unwrap();
            w.refresh(&[account(&labels[j])]);
        }
        let limit = rng.randint(12, 17) as u16;
        let mvw = rng.choice(&[0, 30, 50, 80]);
        let change = rng.randint(1, slot);
        let later = ((limit + rng.randint(0, 3) as u16).min(24), rng.choice(&[0, mvw]));
        assert_eq!((days, change), (n(&c["gapDays"]), n(&c["changeAtSlot"])), "{at}: the draws");
        let got = shortcut_diff(&w, &patched(nid, (limit, mvw), Some((change, later))), slot, &at);
        assert_eq!(got, diff_of(c), "{at}");
        settled += got.settled;
        partial |= got.settled > 0 && got.settled < got.fixes - 2;
    }
    assert!(settled > 0 && partial, "the shortcut holds in some cases and fails its gates in others");
}

#[test]
fn the_gap_recovery_vector() {
    // 8.1 step 1 after a gap longer than leaseMs: blocks 1 to 5 on the
    // genesis roster, every key voting, then none until slot 40, 8.5 days
    // on. Block 40's nine fixes run each lease against block 5's time, so
    // none ends: every roster keeps its 12 keys, X 0 past the window; the
    // votes from block 41 on are activity, the next fix counts them in X,
    // and finality returns. Block 40's slot processing runs both ways, in
    // full and by the shortcut, which takes 8 of its 9 fixes.
    let v = vectors();
    let x = &v["8"]["gapRecovery"];
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut f = Fork::new(anchor_world(&log_rules(nid), test_keys(), &at), "gr-");
    let none = std::collections::BTreeMap::new();
    f.run(1..6, None, None, &none);
    let sched = f.w.sched.clone();
    let got = shortcut_diff(&f.w, &sched, 40, "gapRecovery");
    assert_eq!(got, diff_of(&x["shortcut"]), "block 40 both ways");
    assert_eq!((got.fixes, got.settled), (9, 8));
    f.run(40..64, None, None, &none);
    let rosters: Vec<DayRow> = f.fixed.iter().map(|(d, r)| (d.to_string(), (r.w, r.x, r.f, r.flags, r.keys))).collect();
    let want: Vec<DayRow> = x["rosters"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(d, r)| (d.clone(), (n(&r["W"]), n(&r["X"]), n(&r["F"]), n(&r["flags"]) as u8, n(&r["keys"]) as u32)))
        .collect();
    assert_eq!(rosters, want, "every day's roster");
    let sc =
        chain_exec::typed::get::<chain_exec::typed::RosterScan, _>(&f.w.s, &chain_state::keys::roster_scan()).unwrap();
    assert_eq!(u64::from(sc.candidates), n(&x["candidates"]), "no lease ended in the gap");
    let fin: Vec<(u64, u64)> = x["finalizedAt"].as_array().unwrap().iter().map(|p| (n(&p[0]), n(&p[1]))).collect();
    assert_eq!(f.summary(Vec::new()).finalized_at, fin, "finality returns");
    // The launch values' gap block: its fix count is the block's; its
    // first fix is 8.1's bound at rule version 1 (fixWork, the group
    // table's leaves among it); its other RU and
    // times rest on 8.1's in-memory estimate [BENCH], so they are not
    // asserted here.
    assert_eq!(n(&x["launchGapBlock"]["fixes"]), 9);
    let bound = n(&v["8"]["fixWork"]["launch"]["ruleVersion1"]["bound"]);
    assert_eq!((n(&x["launchGapBlock"]["firstFixRu"]), bound), (bound, 1_559_236_300));
}

#[test]
fn the_launch_gap_block_at_rule_version_2() {
    // rc.17 item 8 (the reference 8.1, lines 49811-49832 and the work
    // row at line 49781, and 8.3): the launch values' gap block of 9 fixes,
    // 8 by the exact shortcut, under rule version 2. Its first fix, 8.1's
    // bound with the seat's AuthSource reads at rule version 1's cold
    // prices, and its ordinary block are spec_grant_join's (item 7). Here a
    // later full fix, the same at rule set L's in-memory prices, 500 a
    // read more an account; the shortcut, which reads no AuthSource for the
    // seat, rule version 1's; and the block's RU from its parts: its other
    // parts, its fixes and its epochs' steps, 3,647,316,100. The other
    // parts and the fixes the deadline holds (6 by the shortcut) rest on
    // 8.1's in-memory estimate and 8.3's stated times [BENCH], and are the
    // vector's.
    //
    // launchGapBlockActivation (lines 50310-50327): the
    // same gap block across rule version 2's activation
    // (`slot::activate_seat_refs`) adds its bound, every account of a genesis
    // file of 13,796 read and written once at rule version 1's cold prices,
    // 13,796 x (3,700 + 6,900) = 146,237,600 RU (grantJoin.sizes.activation;
    // [L] 95,192,400 at 500 and 6,400). It is versionOnly's case, not a
    // bound: the first fix after the activation runs in full (gate 3, the
    // rule version), and the next too, since a seat moved (gate 2), so 2 of
    // the 8 later fixes leave the shortcut, 6 settled: 2 x (446,457,500 -
    // 174,936,000) = 543,043,000 RU more, 4,336,596,700 in all, 21,682.98 ms
    // at 5 ns a RU, 22,267.92 with the commits. Within the deadline, the
    // forced full fixes count first by the shortcut too, so it holds 3
    // either way, the all-in-full floor.
    use chain_exec::prices::Prices;
    use chain_tx::rules::RuleSetKind;
    let v = vectors();
    let x = &v["8"]["gapRecovery"]["launchGapBlockRuleVersion2"];
    let one = &v["8"]["gapRecovery"]["launchGapBlock"];
    let (cold, mem) = (Prices::table(RuleSetKind::V1), Prices::table(RuleSetKind::L));
    let (bound, _) = common::fix_figures(&cold, true);
    let (full, _) = common::fix_figures(&mem, true);
    let (fixes, settled) = (n(&x["fixes"]), n(&x["settled"]));
    assert_eq!((fixes, settled), (9, 8));
    assert_eq!((n(&x["laterFullRu"]), full), (full, common::fix_figures(&mem, false).0 + 13_796 * 500));
    assert_eq!(n(&x["laterShortcutRu"]), n(&one["laterShortcutRu"]), "the shortcut reads no AuthSource");
    assert_eq!(n(&x["epochsRu"]), n(&x["gapEpochs"]) * n(&x["epochStepRu"]));
    let other = n(&x["otherRu"]);
    let ru = other + bound + n(&x["laterShortcutRu"]) * settled + full * (fixes - 1 - settled) + n(&x["epochsRu"]);
    assert_eq!((n(&x["ru"]), ru), (ru, 3_647_316_100));
    assert_eq!(n(&x["fixesAtLeastWithinDeadline"]["shortcut"]["fixes"]), 6);
    // The activation.
    let a = &v["8"]["gapRecovery"]["launchGapBlockActivation"];
    let accounts = u64::from(chain_tx::consensus::MAX_GENESIS_ACCOUNTS);
    let activation = accounts * (cold.read() + cold.commit());
    assert_eq!((accounts, cold.read(), cold.commit()), (13_796, 3_700, 6_900));
    assert_eq!(
        (activation, n(&v["8"]["grantJoin"]["sizes"]["activation"])),
        (146_237_600, 146_237_600),
        "the activation's bound"
    );
    assert_eq!(accounts * (mem.read() + mem.commit()), 95_192_400, "[L] at 500 and 6,400");
    for k in ["fixes", "otherRu", "firstFixRu", "laterFullRu", "laterShortcutRu", "epochsRu", "commitMsAt5Ns"] {
        assert_eq!(a[k], x[k], "launchGapBlockActivation: {k} as rule version 2's");
    }
    // Two later fixes in full that rule version 2's block settles: the
    // first after the activation and the next.
    let forced = 2;
    assert_eq!(n(&a["settled"]), settled - forced, "launchGapBlockActivation: two more in full");
    let ru_a = ru + activation + forced * (full - n(&x["laterShortcutRu"]));
    assert_eq!((n(&a["ru"]), ru_a), (4_336_596_700, 4_336_596_700), "launchGapBlockActivation");
    let ms = |j: &Json| j.as_f64().unwrap();
    let close = |a: f64, b: f64| (a - b).abs() < 1e-6;
    let more = (ru_a - ru) as f64 * 5e-6;
    assert!(close(ms(&a["msAt5Ns"]) - ms(&x["msAt5Ns"]), more), "its time at 5 ns");
    assert!(close(ms(&a["msAt5NsWithCommits"]) - ms(&x["msAt5NsWithCommits"]), more), "and with the commits");
    let at = |j: &Json, way: &str, k: &str| j["fixesAtLeastWithinDeadline"][way][k].clone();
    let deadline = |j: &Json, way: &str| n(&at(j, way, "fixes"));
    assert_eq!((deadline(a, "full"), deadline(a, "shortcut")), (3, 3), "3 fixes either way, the forced full first");
    // In full, the first fix's activation alone moves the time; by the
    // shortcut, the 3 are the full fixes' 3, and one more would be a
    // shortcut's day.
    assert!(close(ms(&at(a, "full", "msAtMost")) - ms(&at(x, "full", "msAtMost")), activation as f64 * 5e-6));
    assert_eq!(at(a, "shortcut", "msAtMost"), at(a, "full", "msAtMost"), "the same 3 fixes");
    let step = |j: &Json| ms(&at(j, "shortcut", "msAtMostPlusOne")) - ms(&at(j, "shortcut", "msAtMost"));
    assert!(close(step(a), step(x)), "one more by the shortcut");
}

#[test]
fn a_gap_block_reads_a_cluster_party_once() {
    // 8.1 step 3's party (L2) through a gap block's later fixes: g1's and
    // g7's wallets in one cluster of two leaves cap together, so the
    // gap's rosters differ from those of the same weights in clusters of
    // their own, and every way of running the block (the full fix, from
    // memory, by the shortcut) gives the same records.
    use chain_exec::tdh::TdhLeaf;
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let run = |joint: bool| {
        let accounts = genesis();
        let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
        let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
        let mut leaves: Vec<TdhLeaf> = accounts
            .iter()
            .map(|(l, _, x)| {
                let wa = wallet(l);
                TdhLeaf { wallet: wa, cid: cid_of(&wa), identity_tdh: *x, wallet_tdh: *x, wallet_count: 1 }
            })
            .collect();
        if joint {
            let cid = cid_of(&wallet("g1"));
            for l in leaves.iter_mut().filter(|l| l.wallet == wallet("g1") || l.wallet == wallet("g7")) {
                *l = TdhLeaf { cid, identity_tdh: 1_100, wallet_count: 2, ..*l };
            }
        }
        leaves.sort_by_key(|l| l.wallet);
        w.tdh_leaves(N0, leaves);
        w.roster_scan(1_000_000_000);
        let sched = w.sched.clone();
        shortcut_diff(&w, &sched, 24, if joint { "one cluster" } else { "two clusters" })
    };
    let (alone, joint) = (run(false), run(true));
    assert_eq!(alone.fixes, 6);
    assert_ne!(alone.roster_roots, joint.roster_roots, "g1 and g7 cap as one party");
    assert!(joint.settled > 0, "the shortcut holds after the first fixes");
}

/// One background day of `advance_by_days`: its day, the slot it ran to,
/// the days it fixed, and the roots after it.
type AdvanceDay = (u32, u64, Vec<u32>, (B32, B32));

/// Slot processing from `w`'s head to `slot` under `sched` as a node runs
/// it in the background (the reference's `advance_run`, incremental): a
/// gap day at a time from a context at the day's last slot, each day's
/// leases at the parent's time (`advance` takes it from the context's
/// parent), its later fixes as `later` says, then the block's
/// checkpoints. `between(day, s)` may write the state between two days.
/// Returns the state, what ran, and each day.
fn advance_by_days(
    w: &World,
    sched: &Schedule,
    slot: u64,
    later: chain_exec::consensus::slot::Later,
    between: &mut dyn FnMut(u32, &mut chain_state::State),
) -> (chain_state::State, chain_exec::consensus::slot::SlotRan, Vec<AdvanceDay>) {
    use chain_exec::consensus::slot::{self, Committed, Progress, SlotRan};
    let parent = w.s.copy_full();
    let mut s = w.s.copy_full();
    let store = common::OneFork::new(&w.rosters, &parent);
    let committed = Committed::new(&parent, &store);
    let mut p = Progress::after(&ctx(slot, w.head, sched, &committed, &chain_exec::settle::EveryHolder));
    let mut days = Vec::new();
    let mut t = w.head.0;
    while t < slot {
        let d = sched.cycle_day(t + 1).unwrap() as u32;
        let end = (sched.slot_at_ms((u64::from(d) + 1) * chain_tx::rules::DAY_MS).unwrap() - 1).min(slot);
        let n = p.ran.fixes.len();
        let cx = ctx(end, w.head, sched, &committed, &chain_exec::settle::EveryHolder);
        slot::advance(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, end, w.height + 1, &mut p).unwrap();
        days.push((d, end, p.ran.fixes[n..].iter().map(|f| f.day).collect(), s.roots()));
        between(d, &mut s);
        t = end;
    }
    let cx = ctx(slot, w.head, sched, &committed, &chain_exec::settle::EveryHolder);
    let checkpoints = slot::checkpoints(&mut s, &cx).unwrap();
    let ran = p.ran.join(SlotRan { checkpoints, ..SlotRan::default() });
    (s, ran, days)
}

/// The vectors' mutation: slot processing from `w`'s head to `slot` a gap
/// day at a time, each day run as if its parent were a block at the slot
/// the day before ended at, the lists of the gap's fixes so far committed
/// beside it. Each day's fixes so take that day's own start as their lease
/// time, with its slot's leaseMs; `advance` takes its lease time from its
/// context's parent alone. Then the block's checkpoints. Returns the state
/// and what ran.
fn advance_from_each_day(
    w: &World,
    sched: &Schedule,
    slot: u64,
    later: chain_exec::consensus::slot::Later,
) -> (chain_state::State, chain_exec::consensus::slot::SlotRan) {
    use chain_exec::consensus::slot::{self, Committed, Progress, SlotRan};
    let mut s = w.s.copy_full();
    let mut lists = w.rosters.clone();
    let mut ran = SlotRan::default();
    let mut t = w.head.0;
    while t < slot {
        let d = sched.cycle_day(t + 1).unwrap() as u32;
        let end = (sched.slot_at_ms((u64::from(d) + 1) * chain_tx::rules::DAY_MS).unwrap() - 1).min(slot);
        let parent = s.copy_full();
        let store = common::OneFork::new(&lists, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(end, (t, w.head.1), sched, &committed, &chain_exec::settle::EveryHolder);
        let mut p = Progress::after(&cx);
        slot::advance(&mut s, &cx, &committed, &w.held, &w.seats, &[], later, end, w.height + 1, &mut p).unwrap();
        for f in &p.ran.fixes {
            lists.0.insert(f.day, f.entries.clone());
        }
        ran = ran.join(p.ran);
        t = end;
    }
    let parent = w.s.copy_full();
    let store = common::OneFork::new(&w.rosters, &parent);
    let committed = Committed::new(&parent, &store);
    let cx = ctx(slot, w.head, sched, &committed, &chain_exec::settle::EveryHolder);
    let checkpoints = slot::checkpoints(&mut s, &cx).unwrap();
    (s, ran.join(SlotRan { checkpoints, ..SlotRan::default() }))
}

/// One block's slot processing from `w`'s head to `slot` under `sched`.
fn run_once(w: &World, sched: &Schedule, slot: u64) -> (chain_state::State, chain_exec::consensus::slot::SlotRan) {
    use chain_exec::consensus::slot::{self, Committed, Later};
    let parent = w.s.copy_full();
    let mut s = w.s.copy_full();
    let store = common::OneFork::new(&w.rosters, &parent);
    let committed = Committed::new(&parent, &store);
    let cx = ctx(slot, w.head, sched, &committed, &chain_exec::settle::EveryHolder);
    let ran = slot::run_with(&mut s, &cx, &committed, &w.held, &w.seats, &[], Later::FAST, w.height + 1).unwrap();
    (s, ran)
}

/// What the two ways must agree on: the state, the fixes, the epochs and
/// checkpoints, and each day's award total. A gap day's last epoch is
/// drawn slot by slot where one run adds it whole; its W_s add up to the
/// same W.
fn same_advance(
    a: &(chain_state::State, chain_exec::consensus::slot::SlotRan),
    b: &(chain_state::State, chain_exec::consensus::slot::SlotRan),
    at: &str,
) {
    assert_eq!(a.0.roots(), b.0.roots(), "{at}: the trees");
    assert_eq!(a.1.fixes, b.1.fixes, "{at}: the fixes");
    assert_eq!(a.1.epochs, b.1.epochs, "{at}: the epochs");
    assert_eq!(a.1.checkpoints, b.1.checkpoints, "{at}: the checkpoints");
    let total = |r: &chain_exec::consensus::slot::SlotRan| {
        r.weights.iter().map(|x| u128::from(x.1)).chain(r.whole.iter().map(|x| u128::from(x.1))).sum::<u128>()
    };
    assert_eq!(total(&a.1), total(&b.1), "{at}: the weights");
}

#[test]
fn the_gap_advance_incremental_vector() {
    // draft B 8.1's background advance: from the genesis roster with r0
    // to r4 listed in block 1 and every key voting in blocks 1 to 5, a gap
    // of 14 days. g6's lease ends exactly at the parent's time and g7's
    // 1 ms after it, g5 is excluded until mid-gap, and minVoteWeight rises
    // to 40 from the gap's seventh day. The state advanced a gap day at a
    // time, each day's roots as the vector's, then the block's
    // checkpoints, is the state one block's slot processing leaves. With
    // each day's own start as the lease time (the mutation), g7's lease
    // ends in the gap and the states differ.
    use chain_exec::typed::{self, Incident, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["gapAdvanceIncremental"];
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let extra = [("r0", 12usize, 300u64), ("r1", 13, 150), ("r2", 14, 90), ("r3", 15, 40), ("r4", 16, 1_000)];
    let mut tdh: Vec<([u8; 20], u64)> = accounts.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.extend(extra.iter().map(|(l, _, x)| (wallet(l), *x)));
    w.tdh_day(N0, &tdh);
    let auths: Vec<_> = extra.iter().map(|(l, k, _)| w.auth(l, &[(*k, 1)], [0; 32], 1)).collect();
    let mut f = Fork::new(w, "ga-");
    f.run(1..6, None, None, &std::collections::BTreeMap::from([(1, auths)]));
    let mut w = f.w;
    let ps = w.head.0;
    assert_eq!(ps, n(&x["parentSlot"]));
    let base = w.rules_at(0).clone();
    let t_parent = w.lease_at(ps);
    for (lab, edge) in [("g6", 0), ("g7", 1)] {
        let k = chain_state::keys::validator_auth(&account(lab));
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        let am = t_parent - base.lease_ms + edge;
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: am, last_vote_ms: 0, ..va }).unwrap();
        w.refresh(&[account(lab)]);
    }
    let g5 = account("g5");
    let k5 = chain_state::keys::incident(&g5);
    let i5 = typed::get::<Incident, _>(&w.s, &k5).unwrap();
    typed::put(&mut w.s, &k5, &Incident { excluded_until_day: N0 + 7, ..i5 }).unwrap();
    w.refresh(&[g5]);
    let day_slots = chain_tx::rules::DAY_MS / u64::from(base.slot_ms);
    let slot = ps + day_slots * 14;
    let change = ps + day_slots * 6;
    assert_eq!((slot, change), (n(&x["blockSlot"]), n(&x["ruleChangeAtSlot"])));
    let sched = patched(nid, (base.max_roster_keys, base.min_vote_weight), Some((change, (base.max_roster_keys, 40))));
    let fast = chain_exec::consensus::slot::Later::FAST;
    let (sa, ra, days) = advance_by_days(&w, &sched, slot, fast, &mut |_, _| {});
    let want = x["days"].as_array().unwrap();
    assert_eq!(days.len(), want.len());
    for (got, want) in days.iter().zip(want) {
        let fixes: Vec<u32> = want["fixes"].as_array().unwrap().iter().map(|d| n(d) as u32).collect();
        assert_eq!((got.0, got.1, &got.2), (n(&want["day"]) as u32, n(&want["toSlot"]), &fixes), "day {}", got.0);
        // The registration tree, section 8's: the test world's app tree
        // holds its own stand-ins (its TDH days), so the two ways' app
        // trees are held to each other below, not to the reference's.
        assert_eq!(got.3 .1, b32(&want["registrationRoot"]), "day {}: the registration root after it", got.0);
    }
    let once = run_once(&w, &sched, slot);
    same_advance(&(sa.copy_full(), ra.clone()), &once, "gapAdvanceIncremental");
    assert_eq!(ra.fixes.len() as u64, n(&x["fixes"]));
    assert_eq!(sa.roots().1, b32(&x["registrationRoot"]));
    let roots: Vec<B32> = x["rosterRoots"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(ra.fixes.iter().map(|f| f.record.roster_root).collect::<Vec<_>>(), roots);
    // g6, lapsed, stays listed for the lapse sweep and is on no roster.
    let last = ra.fixes.last().unwrap();
    assert!(last.entries.iter().all(|e| e.account != account("g6")));
    assert!(last.entries.iter().any(|e| e.account == account("g7")));
    assert!(chain_state::records::exists(&sa, &chain_state::keys::lapse_sweep()).unwrap());
    // The mutation: each day's own start as its lease time.
    let (sm, _) = advance_from_each_day(&w, &sched, slot, chain_exec::consensus::slot::Later::FULL);
    let m = &x["mutation"];
    assert!(m["caught"].as_bool().unwrap());
    assert_eq!(sm.roots().1, b32(&m["registrationRoot"]), "the mutation's registration root");
    assert_ne!(sm.roots(), sa.roots(), "the mutation leaves another state");
}

#[test]
fn the_fix_slot_precompute_vector() {
    // draft B 8.1's next-slot processing (gapAdvanceIncremental's
    // `fixSlot`): from the genesis roster, block 1 is the head and slot 2
    // the fix slot of N0 + 1. A node runs slot 2's slot processing from
    // block 1's state alone, before the child comes. The child carries
    // every key's vote for slot 1, an AUTH item listing new account pc,
    // and a FAULTS item proving a key's double vote of slot 1. Checked from
    // the cache it leaves the state, the lists and the output its in-block
    // check leaves, so the body cannot change the cached part.
    use chain_exec::consensus::slot::{self, Committed, Later};
    use chain_tx::consensus::decode_fault_item;
    let v = vectors();
    let x = &v["8"]["gapAdvanceIncremental"]["fixSlot"];
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let mut tdh: Vec<([u8; 20], u64)> = accounts.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.push((wallet("pc"), 200));
    w.tdh_day(N0, &tdh);
    let mut f = Fork::new(w, "pc");
    f.run(1..2, None, None, &std::collections::BTreeMap::new());
    let w = f.w.clone();
    assert_eq!(w.head.0, n(&x["parentSlot"]));
    // The double vote of slot 1 by its committees' lowest test key.
    let roster = &w.rosters.0[&N0];
    let key = w.committees(1).members.iter().flatten().map(|r| w.tk(&roster[*r as usize].key_id)).min().unwrap();
    let mut d = w.double_votes(1, key, &["pa", "pb"], None, None);
    let (a, b) = (d.remove(0), d.remove(0));
    let kid = w.keys[key].key_id;
    let ev = chain_tx::consensus::encode_fault_item(&chain_tx::consensus::Evidence::Votes {
        key_id: kid,
        a: Box::new(a),
        b: Box::new(b),
    })
    .unwrap();
    let ev = decode_fault_item(&ev).unwrap();
    let items = f.items(2, None);
    let it = w.auth("pc", &[(12, 1)], [0; 32], 1);
    // In the block.
    let mut wa = w.clone();
    let in_block = wa.block(2, &items, std::slice::from_ref(&it), std::slice::from_ref(&ev), "pc2");
    assert!(!in_block.auth.is_empty() && !in_block.faults.is_empty());
    // From the cache: slot 2's slot processing from block 1's state alone.
    let mut wb = w.clone();
    let cache = {
        let (parent, sched) = (wb.s.copy_full(), wb.sched.clone());
        let store = common::OneFork::new(&wb.rosters, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(2, wb.head, &sched, &committed, &chain_exec::settle::EveryHolder);
        slot::run_with(&mut wb.s, &cx, &committed, &wb.held, &wb.seats, &[], Later::FAST, wb.height + 1).unwrap()
    };
    assert_eq!(cache.fixes.iter().map(|f| f.day).collect::<Vec<_>>(), [n(&x["fixDay"]) as u32]);
    assert_eq!(n(&x["fixSlot"]), 2);
    assert_eq!(wb.s.roots().1, b32(&x["cachedRoots"]["registrationRoot"]), "the cached registration root");
    assert_eq!(cache.fixes[0].record.roster_root, b32(&x["rosterRoot"]));
    wb.cached = Some(cache);
    let from_cache = wb.block(2, &items, std::slice::from_ref(&it), std::slice::from_ref(&ev), "pc2");
    // The registration tree is section 8's; the app trees, the test
    // world's own, are held to each other.
    assert_eq!(wb.s.roots().1, b32(&x["registrationRoot"]));
    assert_eq!(wa.s.roots(), wb.s.roots(), "the trees");
    assert_eq!(wa.rosters.0, wb.rosters.0, "the lists");
    assert_eq!(format!("{in_block:?}"), format!("{from_cache:?}"), "the block's output");
    assert!(x["same"].as_bool().unwrap());
}

#[test]
fn a_background_advance_judges_leases_at_the_parents_lease_ms() {
    // H2's first case: entries from slots 8 and 16 shorten leaseMs to two
    // days and then one, inside the gap. Every fix of the gap judges its
    // leases at the parent's time under the leaseMs in force at the
    // parent's slot, 7 days, so none ends; the day-by-day advance is one
    // block's run. With each day's own start and its slot's leaseMs, g2,
    // g4 and g6 lapse, and the states differ.
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let tdh: Vec<([u8; 20], u64)> = accounts.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    w.roster_scan(1_000_000_000);
    let day = chain_tx::rules::DAY_MS;
    for (lab, ago) in [("g2", 3 * day), ("g4", 3 * day), ("g6", 3 * day)] {
        let k = chain_state::keys::validator_auth(&account(lab));
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: T0 - ago, last_vote_ms: 0, ..va }).unwrap();
        w.refresh(&[account(lab)]);
    }
    let base = log_rules(nid);
    let two = chain_tx::rules::Rules { lease_ms: 2 * day, ..base.clone() };
    let one = chain_tx::rules::Rules { lease_ms: day, ..base.clone() };
    let slot_ms = u64::from(base.slot_ms);
    let sched = Schedule::new_l(
        vec![
            Entry::new(1, base.params(), 0, T0),
            Entry::new(1, two.params(), 8, T0 + 8 * slot_ms),
            Entry::new(1, one.params(), 16, T0 + 16 * slot_ms),
        ],
        nid,
    );
    use chain_exec::consensus::slot::Later;
    let (sa, ra, _) = advance_by_days(&w, &sched, 24, Later::FAST, &mut |_, _| {});
    let once = run_once(&w, &sched, 24);
    same_advance(&(sa.copy_full(), ra.clone()), &once, "leaseMs changes in the gap");
    assert!(ra.fixes.iter().all(|f| f.record.accounts == 7), "no lease ends");
    // The mutation's fixes in full: the exact shortcut, which reads no
    // lease, would carry the lists the mutation's leases change.
    let (sm, rm) = advance_from_each_day(&w, &sched, 24, Later::FULL);
    assert_ne!(sm.roots(), sa.roots(), "the day's own lease time and leaseMs leave another state");
    let sweep = |s: &chain_state::State| chain_state::records::exists(s, &chain_state::keys::lapse_sweep()).unwrap();
    assert!(sweep(&sm) && !sweep(&sa), "leases end under the mutation, and a lapse pass starts");
    assert!(rm.fixes.iter().any(|f| f.work != ra.fixes[0].work), "its fixes read other records");
}

#[test]
fn a_later_background_day_rewrites_the_marks_through_the_state() {
    // H2's second case: g6's lease ends at the parent's time, so the gap's
    // first fix marks it in LapseBits and starts the pass, and each later
    // day's fix finds the pass under way and rewrites the marks, reading
    // each chunk. The marks come from the fix's own pass over the entries
    // and every LapseBits read is the advancing state's, never the shared
    // reads: a mark planted between two days' fixes, at an index whose
    // lease runs, is gone after the next fix, and the advance is one
    // block's run.
    use chain_exec::typed::{self, LapseBits, ValidatorAuth};
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let tdh: Vec<([u8; 20], u64)> = accounts.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    w.roster_scan(1_000_000_000);
    let lease = w.rules_at(0).lease_ms;
    let parent = w.lease_at(w.head.0);
    let k = chain_state::keys::validator_auth(&account("g6"));
    let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
    typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: parent - lease, last_vote_ms: 0, ..va }).unwrap();
    w.refresh(&[account("g6")]);
    let g6_at = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap().candidate_at - 1;
    // An index whose lease runs.
    let idx = if g6_at == 0 { 1u8 } else { 0 };
    let sched = w.sched.clone();
    let slot = 4 * 4;
    let once = run_once(&w, &sched, slot);
    let mut planted = None;
    let fast = chain_exec::consensus::slot::Later::FAST;
    let (sa, ra, days) = advance_by_days(&w, &sched, slot, fast, &mut |d, s| {
        let kb = chain_state::keys::lapse_bits(0);
        if planted.is_none() && chain_state::records::exists(&*s, &kb).unwrap() {
            let mut bits = typed::get::<LapseBits, _>(&*s, &kb).unwrap().bits;
            bits[0] |= 1 << idx;
            typed::put(s, &kb, &LapseBits { bits }).unwrap();
            planted = Some(d);
        }
    });
    assert_eq!(planted, Some(N0), "a mark planted after the first day's fix");
    assert!(days.iter().filter(|d| !d.2.is_empty()).count() >= 3, "fixes on three days or more");
    assert!(!ra.fixes[1].settled, "the next day's fix runs in full, so it rewrites the marks");
    same_advance(&(sa.copy_full(), ra.clone()), &once, "a planted mark");
    let bits = typed::get::<LapseBits, _>(&sa, &chain_state::keys::lapse_bits(0)).unwrap().bits;
    assert_eq!(bits, vec![1 << g6_at], "g6's mark alone");
    chain_exec::consensus::invariant::check(&sa).unwrap();
}

#[test]
fn a_later_fix_that_ends_leases_reads_the_list_from_memory() {
    // A gap block whose later fixes end leases: g2, g4 and g6 last
    // authorized three days before T0, and an entry from slot 8 shortens
    // leaseMs to two days, so the fix at slot 10 takes the three off the
    // candidate list, the list's last into each one's place; g3 and g5
    // authorized a day and a half before T0, and an entry from slot 16
    // shortens it to a day, so the fix at slot 18 takes those two off the
    // list as the first removals left it. The fixes from memory hold the
    // list as the fixes before them left it, and every way of running the
    // block gives the same records, lists and trees (`shortcut_diff`).
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let accounts = genesis();
    let at: Vec<GenesisAt<'_>> = accounts.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect();
    let mut w = anchor_world(&log_rules(nid), test_keys(), &at);
    let tdh: Vec<([u8; 20], u64)> = accounts.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    w.roster_scan(1_000_000_000);
    let day = chain_tx::rules::DAY_MS;
    for (lab, ago) in [("g2", 3 * day), ("g4", 3 * day), ("g6", 3 * day), ("g3", 3 * day / 2), ("g5", 3 * day / 2)] {
        let k = chain_state::keys::validator_auth(&account(lab));
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: T0 - ago, last_vote_ms: 0, ..va }).unwrap();
        w.refresh(&[account(lab)]);
    }
    let base = log_rules(nid);
    let two = chain_tx::rules::Rules { lease_ms: 2 * day, ..base.clone() };
    let one = chain_tx::rules::Rules { lease_ms: day, ..base.clone() };
    let slot_ms = u64::from(base.slot_ms);
    let sched = Schedule::new_l(
        vec![
            Entry::new(1, base.params(), 0, T0),
            Entry::new(1, two.params(), 8, T0 + 8 * slot_ms),
            Entry::new(1, one.params(), 16, T0 + 16 * slot_ms),
        ],
        nid,
    );
    let got = shortcut_diff(&w, &sched, 24, "leases ending in a later fix");
    assert_eq!(got.fixes, 6);
    // draft B: a lease is judged by the leaseMs in force at the lease
    // time's slot, the parent's, so the shorter leaseMs of the entries
    // inside the gap ends none: all seven stay listed and on the last
    // fix's roster, and no lapse pass starts. Judged by each fix's own
    // slot, five would lapse.
    let mut s = w.s.copy_full();
    let parent = w.s.copy_full();
    let store = common::OneFork::new(&w.rosters, &parent);
    let committed = chain_exec::consensus::slot::Committed::new(&parent, &store);
    let cx = ctx(24, w.head, &sched, &committed, &chain_exec::settle::EveryHolder);
    let ran = chain_exec::consensus::slot::run_with(
        &mut s,
        &cx,
        &committed,
        &w.held,
        &w.seats,
        &[],
        chain_exec::consensus::slot::Later::FAST,
        w.height + 1,
    )
    .unwrap();
    let sc = typed::get::<chain_exec::typed::RosterScan, _>(&s, &chain_state::keys::roster_scan()).unwrap();
    assert_eq!(sc.candidates, 7, "a fix removes none");
    assert!(ran.fixes.iter().all(|f| f.record.accounts == 7), "every lease runs at the parent's leaseMs");
    assert!(!chain_state::records::exists(&s, &chain_state::keys::lapse_sweep()).unwrap());
    // Each fix's own slot's leaseMs, the mutation: g2, g4 and g6 lapse at
    // the fix of slot 10, and g3 and g5 too at slot 18.
    let day = chain_tx::rules::DAY_MS;
    let lapsed_at = |slot: u64| {
        let lease = sched.rules_at(slot).unwrap().lease_ms;
        let parent = sched.slot_start_ms(w.head.0).unwrap();
        [("g2", 3 * day), ("g4", 3 * day), ("g6", 3 * day), ("g3", 3 * day / 2), ("g5", 3 * day / 2)]
            .iter()
            .filter(|(_, ago)| T0 - ago + lease <= parent)
            .count()
    };
    assert_eq!((lapsed_at(0), lapsed_at(10), lapsed_at(18)), (0, 3, 5));
}
