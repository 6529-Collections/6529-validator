//! P61 8.2 from rule version 3 (D180) through `chain_exec::consensus`:
//! vector `"8".proposerLiveness`, as, the
//! reference's `vectors_liveness`; and from rule version 4 vector
//! `"8".proposerBackup`, the reference's `vectors_backup`, each slot's
//! backup maker (`check_backup_case`). Its worlds run the launch clock on the vectors'
//! network: entry 0 at rule version 1 at day N0's start, rule version 2's
//! entry at N0 + 1 and rule version 3's (`"3".ruleV3Entry`, P 4) at N0 + 2,
//! epoch 720, each built by `schedule::rule_entry`. A case gives the roster
//! lists with each entry's account, the Participation bits, Finality's
//! oldestEpoch and the seed mixes; each epoch's window, seen keys, eligible
//! entries and V; and each slot's hash or roster point, r, entry and
//! offset, which `committees::draw` must give. `values` gives the roster
//! slots' cadence, golden step and offset c; `lockIn` the hash a seeded
//! roster slot would read for each of its mixes; `layout` and `split`, for
//! each of their 90 slots, the hash a seeded roster slot would read and
//! the one a hashed one would; and every roster slot in every other case
//! both (`seededHash`, `slotHash`), so the mutations replay here. Each is
//! checked against chain-exec's `proposer_hash` of the slot's seed mix and
//! the slot hash below (`slot_hash`), and each refuted design is shown to
//! move some roster slot's proposer (the test
//! `the_roster_slots_hashes_and_the_refuted_designs`).

mod common;

use std::collections::BTreeMap;

use chain_exec::consensus::committees;
use chain_exec::consensus::ffg::{self, Finality};
use chain_exec::consensus::randao::{self, Invalid};
use chain_exec::consensus::{Cx8, NoBls, RosterEntry, RosterLists};
use chain_exec::typed::{self, Participation, RandaoMix, RandaoState};
use chain_exec::ExecError;
use chain_state::keys;
use chain_state::records;
use chain_state::State;
use chain_tx::hash::{unhex, unhex32, Abi, B32};
use chain_tx::params::Param;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn liveness(v: &Json) -> &Json {
    &v["8"]["proposerLiveness"]
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn arr(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap()
}

/// The vectors' network, `"1".network.validator2`.
fn nid(v: &Json) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

/// The worlds' clock and schedule.
struct World {
    nid: B32,
    n0: u32,
    sched: Schedule,
}

impl World {
    /// Entry 0 at rule version 1 at day N0's start, rule version 2 from
    /// N0 + 1 and rule version 3 from N0 + 2 (`rule_entry`), then `later`:
    /// (day offset, rule version, params), the reference's `_entries`.
    fn new(v: &Json, later: &[(u64, u32, Vec<Param>)]) -> World {
        let nid = nid(v);
        let v1 = Rules::v1(nid);
        let n0 = v1.issuance_start_day;
        let t0 = u64::from(n0) * DAY_MS;
        let spd = DAY_MS / u64::from(v1.slot_ms);
        let mut es = vec![Entry::new(1, v1.params(), 0, t0)];
        for (rv, day) in [(2, n0 + 1), (3, n0 + 2)] {
            let e = rule_entry(&Schedule::new(es.clone(), nid), rv, Some(day)).unwrap();
            es.push(e);
        }
        for (d, rv, params) in later {
            es.push(Entry::new(*rv, params.clone(), d * spd, t0 + d * DAY_MS));
        }
        let sched = Schedule::new(es, nid);
        assert_eq!(sched.check(), Vec::<String>::new());
        World { nid, n0, sched }
    }

    fn first(&self, e: u64) -> u64 {
        self.sched.epoch_first_slot(e).unwrap()
    }

    fn day(&self, slot: u64) -> u32 {
        self.sched.cycle_day(slot).unwrap() as u32
    }

    fn rules(&self, e: u64) -> &Rules {
        self.sched.rules_at(self.first(e)).unwrap()
    }

    fn cx<'a>(&'a self, slot: u64, lists: &'a Lists) -> Cx8<'a> {
        Cx8 {
            slot,
            parent_slot: slot.saturating_sub(1),
            parent_root: [0; 32],
            sched: &self.sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &NoBls,
            rosters: lists,
        }
    }
}

/// A case's roster lists, by day, and each keyId's test key.
#[derive(Default)]
struct Lists {
    days: BTreeMap<u32, Vec<RosterEntry>>,
    keys: BTreeMap<B32, u64>,
}

impl Lists {
    /// `rosters`: day -> [{testKey, keyId, account, weight}], ascending by
    /// keyId.
    fn of(rosters: &Json) -> Lists {
        let mut l = Lists::default();
        for (d, r) in rosters.as_object().unwrap() {
            let es: Vec<(u64, B32, B32, u64)> = arr(r)
                .iter()
                .map(|e| (n(&e["testKey"]), b32(&e["keyId"]), b32(&e["account"]), n(&e["weight"])))
                .collect();
            l.put(d.parse().unwrap(), &es);
        }
        l
    }

    /// Day `day`'s list from (testKey, keyId, account, weight), which must
    /// ascend by keyId.
    fn put(&mut self, day: u32, es: &[(u64, B32, B32, u64)]) {
        assert!(es.windows(2).all(|p| p[0].1 < p[1].1), "day {day}: ascending by keyId");
        let entry = |&(k, key_id, account, weight): &(u64, B32, B32, u64)| {
            self.keys.insert(key_id, k);
            RosterEntry { key_id, pubkey: [0; 48], account, weight, first: false, active: true }
        };
        let list = es.iter().map(entry).collect();
        self.days.insert(day, list);
    }

    fn list(&self, day: u32) -> &[RosterEntry] {
        &self.days[&day]
    }

    fn key(&self, key_id: &B32) -> u64 {
        self.keys[key_id]
    }

    /// The bits of the roster of `day` with the test keys `keys` set.
    fn bits(&self, day: u32, keys: &[u64]) -> Vec<u8> {
        let l = self.list(day);
        let on = (0..).zip(l).filter(|(_, e)| keys.contains(&self.key(&e.key_id))).map(|(i, _)| i);
        chain_tx::consensus::participation_bits(l.len() as u32, on).unwrap()
    }
}

impl RosterLists for Lists {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.days.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.days.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// A state with `participation` (epoch -> bits) and RandaoMix[e] for each
/// (e, mix) of `mixes`, RandaoState after the last.
fn state(participation: &Json, mixes: &[(u64, B32)]) -> State {
    let mut s = State::new();
    for (e, bits) in participation.as_object().unwrap() {
        let bits = unhex(bits.as_str().unwrap()).unwrap();
        typed::put(&mut s, &keys::participation(e.parse().unwrap()), &Participation { bits }).unwrap();
    }
    put_mixes(&mut s, mixes);
    s
}

fn put_mixes(s: &mut State, mixes: &[(u64, B32)]) {
    for (e, mix) in mixes {
        typed::put(s, &keys::randao_mix(*e), &RandaoMix { mix: *mix }).unwrap();
    }
    if let Some((last, mix)) = mixes.iter().max_by_key(|(e, _)| *e) {
        let st = RandaoState { mix: *mix, last_epoch: *last, oldest_epoch: 0, genesis_mix: [0xEE; 32] };
        typed::put(s, &keys::randao_state(), &st).unwrap();
    }
}

fn set_oldest(s: &mut State, oldest: u64) {
    typed::put(s, &keys::finality(), &Finality { oldest_epoch: oldest, ..Finality::default() }).unwrap();
}

fn oldest(s: &State) -> u64 {
    typed::get::<Finality, _>(s, &keys::finality()).unwrap().oldest_epoch
}

/// RandaoMix[e - 2] of each drawn epoch, from its `seedMix`.
fn epoch_mixes<'a>(epochs: impl IntoIterator<Item = &'a Json>) -> Vec<(u64, B32)> {
    epochs.into_iter().map(|x| (n(&x["epoch"]) - 2, b32(&x["seedMix"]))).collect()
}

fn window_of(x: &Json) -> Option<(u64, u64)> {
    match x {
        Json::Null => None,
        Json::Array(a) => Some((n(&a[0]), n(&a[1]))),
        _ => Some((n(&x["first"]), n(&x["last"]))),
    }
}

/// Epoch `x["epoch"]`'s eligibility against the vector, with Finality's
/// oldestEpoch `oldest`: its window, the test keys seen, V and the rule,
/// and the eligible entries where the case lists them.
fn check_eligibility(at: &str, x: &Json, oldest: u64, w: &World, l: &Lists, s: &mut State) {
    let e = n(&x["epoch"]);
    set_oldest(s, oldest);
    let first = w.first(e);
    let got = committees::eligibility(s, &w.cx(first, l), first).unwrap();
    assert_eq!(got.window, window_of(&x["window"]), "{at} epoch {e}: window");
    let seen = got.seen.as_ref().map(|ks| {
        let mut t: Vec<u64> = ks.iter().map(|k| l.key(k)).collect();
        t.sort_unstable();
        t
    });
    let want = (!x["seen"].is_null()).then(|| arr(&x["seen"]).iter().map(n).collect::<Vec<u64>>());
    assert_eq!(seen, want, "{at} epoch {e}: seen");
    let want = (!x["V"].is_null()).then(|| n(&x["V"]));
    assert_eq!(got.eligible.as_ref().map(|(_, v)| *v), want, "{at} epoch {e}: V");
    if x.get("eligible").is_some() {
        let roster = l.list(w.day(first));
        let es = got
            .eligible
            .as_ref()
            .map(|(idx, _)| idx.iter().map(|&i| (u64::from(i), l.key(&roster[i as usize].key_id))).collect::<Vec<_>>());
        let want = (!x["eligible"].is_null())
            .then(|| arr(&x["eligible"]).iter().map(|y| (n(&y["index"]), n(&y["testKey"]))).collect::<Vec<_>>());
        assert_eq!(es, want, "{at} epoch {e}: eligible entries");
    }
    let rule = if got.eligible.is_some() { "eligible" } else { "roster" };
    assert_eq!(rule, x["rule"].as_str().unwrap(), "{at} epoch {e}: rule");
}

/// One slot's draw against the vector: whether it is a roster slot, h (the
/// hash, or the point), r, the entry and its keyId, and the offset; and
/// rule version 1's entry from the slot's seed mix. Returns the draw.
fn check_slot(at: &str, sl: &Json, w: &World, l: &Lists, s: &State) -> committees::Draw {
    let slot = n(&sl["slot"]);
    let d = committees::draw(s, &w.cx(slot, l), slot).unwrap();
    let got = (d.roster_slot, d.h, d.r, u64::from(d.index), d.entry.key_id, d.offset);
    let want = (
        sl["rosterSlot"].as_bool().unwrap(),
        b32(&sl["h"]),
        n(&sl["r"]),
        n(&sl["index"]),
        b32(&sl["keyId"]),
        n(&sl["draw"]),
    );
    assert_eq!(got, want, "{at} slot {slot}: (rosterSlot, h, r, index, keyId, draw)");
    let roster = l.list(w.day(slot));
    assert_eq!(d.w, roster.iter().map(|e| e.weight).sum::<u64>(), "{at} slot {slot}: W");
    assert_eq!(roster[d.index as usize], d.entry, "{at} slot {slot}");
    // The seed mix the state gives the slot's epoch, and rule version 1's
    // entry: the same hash mod W over the roster by keyId.
    let mix = b32(&sl["seedMix"]);
    let e = w.sched.epoch(slot).unwrap();
    assert_eq!(committees::seed_mix(s, e).unwrap(), mix, "{at} slot {slot}: seedMix");
    let h1 = committees::proposer_hash(&w.nid, slot, &mix);
    let (i1, _) = committees::walk((0..).zip(roster.iter().map(|e| e.weight)), committees::hash_mod(&h1, d.w)).unwrap();
    assert_eq!(
        (u64::from(i1), roster[i1 as usize].key_id),
        (n(&sl["v1Index"]), b32(&sl["v1KeyId"])),
        "{at} slot {slot}: rule version 1's entry"
    );
    if d.roster_slot {
        // The two hashes every roster slot gives: what a seeded roster slot
        // would read, the slot's own proposer hash, and what a hashed one
        // would read.
        assert_eq!(b32(&sl["seededHash"]), h1, "{at} slot {slot}: seededHash");
        assert_eq!(b32(&sl["slotHash"]), slot_hash(&w.nid, slot), "{at} slot {slot}: slotHash");
    } else {
        assert_eq!(d.h, h1, "{at} slot {slot}: the hash rule version 1 takes too");
        assert!(sl.get("seededHash").is_none() && sl.get("slotHash").is_none(), "{at} slot {slot}");
    }
    d
}

/// The genesis state: the anchor's registration records
/// (`"8".genesis.registrationRecords`), RandaoState among them.
fn genesis_state(v: &Json) -> State {
    use chain_state::state::StateWrite;
    let mut s = State::new();
    for r in arr(&v["8"]["genesis"]["registrationRecords"]) {
        let bytes = |x: &Json| unhex(x.as_str().unwrap()).unwrap();
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

/// The hash a hashed roster slot would read (mutation
/// ROSTER_SLOT_HASHED, the design 8.2 refutes): `H("6529.ChainRosterSlot.v1",
/// bytes32 NETWORK_ID, uint64 s)`, the roster slots' own tag with the slot.
fn slot_hash(nid: &B32, slot: u64) -> B32 {
    Abi::tagged("6529.ChainRosterSlot.v1").bytes32(nid).uint(slot.into()).hash()
}

/// A roster slot's two refuted draws, from its vector's hashes walked as
/// the real draw walks, by account and keyId: the seeded one's index
/// (`seededHash` mod W) and the hashed one's (`slotHash` mod W).
fn refuted(sl: &Json, roster: &[RosterEntry]) -> (u32, u32) {
    let w: u64 = roster.iter().map(|e| e.weight).sum();
    let mut order: Vec<u32> = (0..roster.len() as u32).collect();
    order.sort_by_key(|&i| (roster[i as usize].account, roster[i as usize].key_id));
    let at = |h: &B32| {
        committees::walk(order.iter().map(|&i| (i, roster[i as usize].weight)), committees::hash_mod(h, w)).unwrap().0
    };
    (at(&b32(&sl["seededHash"])), at(&b32(&sl["slotHash"])))
}

/// An epoch's draw (`_draws`): its eligibility, W and every slot.
fn check_epoch(at: &str, x: &Json, w: &World, l: &Lists, s: &mut State) -> usize {
    let e = n(&x["epoch"]);
    let first = w.first(e);
    assert_eq!(u64::from(w.day(first)), n(&x["day"]), "{at} epoch {e}: day");
    check_eligibility(at, x, n(&x["oldestEpoch"]), w, l, s);
    assert_eq!(l.list(w.day(first)).iter().map(|e| e.weight).sum::<u64>(), n(&x["W"]), "{at} epoch {e}: W");
    let slots = arr(&x["slots"]);
    assert_eq!(slots.len(), usize::from(w.rules(e).slots_per_epoch));
    for (j, sl) in slots.iter().enumerate() {
        assert_eq!(n(&sl["slot"]), first + j as u64, "{at} epoch {e}: its slots in order");
        let d = check_slot(at, sl, w, l, s);
        let v = (!x["V"].is_null() && !d.roster_slot).then(|| n(&x["V"]));
        assert_eq!(d.v, v, "{at} slot {}: V", first + j as u64);
    }
    slots.len()
}

/// A one-epoch case (`allSeen`, `empty`, a `halfFloor` case):
/// {draw, participation, rosters}.
fn check_small(at: &str, c: &Json, w: &World) -> usize {
    let l = Lists::of(&c["rosters"]);
    let mut s = state(&c["participation"], &epoch_mixes([&c["draw"]]));
    check_epoch(at, &c["draw"], w, &l, &mut s)
}

#[test]
fn the_values_and_the_window() {
    // values: I 2 and P 4 from rule version 3's entry at epoch 720, the
    // first of day N0 + 2. window: e's window is e - 7 to e - 4, its last
    // record final at the end of e - 3, before seedMix(e), RandaoMix[e -
    // 2], is fixed at the end of e - 2; the retention floor at e keeps it.
    let v = vectors();
    let x = liveness(&v);
    let w = World::new(&v, &[]);
    let values = &x["values"];
    let e3 = n(&values["ruleVersion3Epoch"]);
    let r = w.rules(e3);
    assert_eq!(
        (r.version, u64::from(r.vote_inclusion_epochs), u64::from(r.proposer_window())),
        (3, n(&values["voteInclusionEpochs"]), n(&values["proposerWindowEpochs"]))
    );
    assert_eq!((w.rules(e3 - 1).version, w.rules(e3 - 1).proposer_window()), (2, 0));
    assert_eq!(
        (committees::ROSTER_SLOT_EPOCHS, committees::ROSTER_GOLDEN, committees::roster_slot_offset(&w.nid)),
        (n(&values["rosterSlotEpochs"]), n(&values["rosterSlotGolden"]), n(&values["rosterSlotOffset"]))
    );
    assert_eq!(w.day(w.first(e3)), w.n0 + 2);
    assert_eq!(w.day(w.first(e3) - 1), w.n0 + 1);
    let i = n(&values["voteInclusionEpochs"]);
    let cases = arr(&x["window"]);
    assert_eq!(cases.len(), 3);
    for c in cases {
        let e = n(&c["epoch"]);
        let r = w.rules(e);
        let p = u64::from(r.proposer_window());
        let (first, last) = committees::window(r, e, e - i - p - 1).unwrap();
        assert_eq!((first, last), (n(&c["first"]), n(&c["last"])), "epoch {e}");
        assert_eq!(ffg::retention_floor(r, e), n(&c["retentionFloor"]), "epoch {e}");
        assert_eq!(first, ffg::retention_floor(r, e), "epoch {e}: the floor keeps the window");
        assert_eq!(last + i - 1, n(&c["lastFinalAtEndOf"]), "epoch {e}");
        assert_eq!(e - 2, n(&c["seedFixedAtEndOf"]), "epoch {e}");
        assert_eq!(c["seedMixRecord"].as_str().unwrap(), format!("RandaoMix[{}]", e - 2));
        assert!(last + i - 1 < e - 2, "epoch {e}: final before the seed");
        // One epoch less kept, and no window.
        assert_eq!(committees::window(r, e, first + 1), None, "epoch {e}");
    }
    // Under rule version 2, and before epoch 0, no window.
    assert_eq!(committees::window(w.rules(e3 - 1), e3 - 1, 0), None);
    assert_eq!(committees::window(r, 6, 0), None);
    assert_eq!(committees::window(r, 7, 0), Some((0, 3)));
}

#[test]
fn the_main_case() {
    // Day N0 + 3's first epochs, 1,080 to 1,084, and 1,079 before them:
    // keys 4 and 9 never vote, key 10 stops, key 11 comes back, key 12
    // joins on N0 + 3 and key 5 leaves, so the window of 1,080 to 1,082
    // reads day N0 + 2's bits by keyId. 1,080's and 1,084's first slots are
    // roster slots. A slot whose rule version 1 proposer never votes, or
    // stopped, refuses that key's header with 0x2C0B.
    let v = vectors();
    let x = &liveness(&v)["main"];
    let w = World::new(&v, &[]);
    let l = Lists::of(&x["rosters"]);
    let epochs = arr(&x["epochs"]);
    assert_eq!(epochs.len(), 6);
    let mut s = state(&x["participation"], &epoch_mixes(epochs));
    let mut slots = 0;
    for e in epochs {
        slots += check_epoch("main", e, &w, &l, &mut s);
    }
    assert_eq!(slots, 48);
    let roster_slots: Vec<u64> = epochs
        .iter()
        .flat_map(|e| arr(&e["slots"]))
        .filter(|s| s["rosterSlot"] == true)
        .map(|s| n(&s["slot"]))
        .collect();
    assert_eq!(roster_slots, [8 * 1_080, 8 * 1_084]);
    let refusals = arr(&x["refusals"]);
    assert_eq!(refusals.len(), 3);
    for r in refusals {
        let slot = n(&r["slot"]);
        let e = w.sched.epoch(slot).unwrap();
        let ep = epochs.iter().find(|x| n(&x["epoch"]) == e).unwrap();
        set_oldest(&mut s, n(&ep["oldestEpoch"]));
        let cx = w.cx(slot, &l);
        let refused = b32(&r["proposerKeyId"]);
        assert_eq!(l.key(&refused), n(&r["v1TestKey"]), "slot {slot}");
        let got = randao::check_header(&s, &cx, &refused, &[0; 96]).unwrap();
        assert_eq!(got, Err(Invalid::NotProposer), "slot {slot}");
        let reject = Invalid::NotProposer.reject().unwrap();
        assert_eq!(
            (u64::from(reject.code), u64::from(reject.detail), Some(chain_tx::codes::name(reject.code))),
            (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"]), r["refusal"]["name"].as_str()),
            "slot {slot}"
        );
        assert_eq!(committees::proposer(&s, &cx, slot).unwrap().key_id, b32(&r["proposer"]), "slot {slot}");
    }
}

#[test]
fn every_key_seen_no_key_seen_and_the_half_floor() {
    // allSeen: V is W, and every slot's proposer is rule version 1's.
    // empty: no vote in the window, V 0, the roster draw. halfFloor: V
    // exactly half of W draws the roster, above half the eligible, and a
    // coalition of 40% that sees only itself the roster.
    let v = vectors();
    let x = liveness(&v);
    let w = World::new(&v, &[]);
    assert_eq!(check_small("allSeen", &x["allSeen"], &w), 8);
    let d = &x["allSeen"]["draw"];
    assert_eq!(d["V"], d["W"]);
    assert!(arr(&d["slots"]).iter().all(|s| s["index"] == s["v1Index"]));
    assert_eq!(check_small("empty", &x["empty"], &w), 8);
    let d = &x["empty"]["draw"];
    assert!(arr(&d["seen"]).is_empty() && d["rule"] == "roster");
    let cases = arr(&x["halfFloor"]);
    let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["half", "aboveHalf", "coalition"]);
    for c in cases {
        check_small(c["name"].as_str().unwrap(), c, &w);
    }
    let rules: Vec<&str> = cases.iter().map(|c| c["draw"]["rule"].as_str().unwrap()).collect();
    assert_eq!(rules, ["roster", "eligible", "roster"]);
}

#[test]
fn the_lock_in_case() {
    // A coalition of 20% with 35% that vote and make no blocks keeps V at
    // 55% and the makers of 15%, keys 3 and 4, out. The roster slots walk
    // until one falls to key 3 or 4; eight other mixes for its epoch give
    // the same proposer; that block's votes for the epoch before count from
    // three epochs after it.
    let v = vectors();
    let x = &liveness(&v)["lockIn"];
    let w = World::new(&v, &[]);
    let l = Lists::of(&x["rosters"]);
    let first = &x["firstEpoch"];
    // Every epoch from the first window on carries the same bits: the
    // votes of the coalition and the keys that make no blocks.
    let bits: Vec<&Json> = x["participation"].as_object().unwrap().values().collect();
    assert!(bits.iter().all(|b| *b == bits[0]));
    let e0 = n(&first["epoch"]);
    let walk = arr(&x["rosterSlots"]);
    let last = n(&walk.last().unwrap()["epoch"]);
    let mut s = State::new();
    for e in e0 - 7..=last + 3 {
        typed::put(&mut s, &keys::participation(e), &Participation { bits: unhex(bits[0].as_str().unwrap()).unwrap() })
            .unwrap();
    }
    put_mixes(&mut s, &epoch_mixes([first]));
    check_epoch("lockIn", first, &w, &l, &mut s);
    assert_eq!((n(&first["V"]), n(&first["W"])), (550, 1_000));
    let makers = [3, 4];
    for (k, sl) in walk.iter().enumerate() {
        let e = n(&sl["epoch"]);
        assert_eq!(n(&sl["slot"]), w.first(e), "lockIn epoch {e}: its first slot");
        set_oldest(&mut s, e - 7);
        put_mixes(&mut s, &[(e - 2, b32(&sl["seedMix"]))]);
        let d = check_slot("lockIn", sl, &w, &l, &s);
        assert!(d.roster_slot, "lockIn epoch {e}");
        assert_eq!(l.key(&d.entry.key_id), n(&sl["testKey"]), "lockIn epoch {e}");
        assert_eq!(
            makers.contains(&n(&sl["testKey"])),
            k + 1 == walk.len(),
            "lockIn epoch {e}: the walk stops at a maker"
        );
    }
    // No seed mix moves the roster slot's proposer.
    let won = walk.last().unwrap();
    let (ew, sw) = (n(&won["epoch"]), n(&won["slot"]));
    // A seeded roster slot (mutation ROSTER_SLOT_SEEDED) would read each
    // mix's hash, and the mixes would move its proposer.
    let grind = arr(&x["grindMixes"]);
    assert_eq!(grind.len(), 8);
    let mut seeded = std::collections::BTreeSet::new();
    for (g, m) in grind.iter().enumerate() {
        let mix = b32(&m["mix"]);
        put_mixes(&mut s, &[(ew - 2, mix)]);
        let d = committees::draw(&s, &w.cx(sw, &l), sw).unwrap();
        assert_eq!(d.entry.key_id, b32(&won["keyId"]), "mix {g}");
        let h = b32(&m["seededHash"]);
        assert_eq!(committees::proposer_hash(&w.nid, sw, &mix), h, "mix {g}: the seeded hash");
        let mut order: Vec<u32> = (0..l.list(w.day(sw)).len() as u32).collect();
        let roster = l.list(w.day(sw));
        order.sort_by_key(|&i| (roster[i as usize].account, roster[i as usize].key_id));
        let walk = order.iter().map(|&i| (i, roster[i as usize].weight));
        seeded.insert(committees::walk(walk, committees::hash_mod(&h, d.w)).unwrap().0);
    }
    assert!(seeded.len() > 1, "seeded, the mixes would move the roster slot's proposer");
    // Re-entry: the maker's block includes the left-out votes for ew - 1,
    // seen from ew + 3.
    let re = &x["reentry"];
    assert_eq!(Lists::of(&re["rosters"]).days, l.days);
    let part = re["participation"].as_object().unwrap();
    assert_eq!(part.keys().collect::<Vec<_>>(), [&(ew - 1).to_string()]);
    let mut s = state(&re["participation"], &[]);
    for e in e0 - 7..=last + 3 {
        if e != ew - 1 {
            typed::put(
                &mut s,
                &keys::participation(e),
                &Participation { bits: unhex(bits[0].as_str().unwrap()).unwrap() },
            )
            .unwrap();
        }
    }
    let epochs = arr(&re["epochs"]);
    assert_eq!(epochs.iter().map(|x| n(&x["epoch"])).collect::<Vec<_>>(), [ew + 2, ew + 3]);
    for x in epochs {
        // `_draws`' oldestEpoch, e - I - P - 1.
        check_eligibility("lockIn reentry", x, n(&x["epoch"]) - 7, &w, &l, &mut s);
    }
    let seen = |x: &Json| arr(&x["seen"]).iter().map(n).collect::<Vec<_>>();
    assert!(makers.iter().all(|k| !seen(&epochs[0]).contains(k) && seen(&epochs[1]).contains(k)));
}

#[test]
fn the_points_the_layout_and_the_split() {
    // points: a day's 90 roster slots leave gaps of at most three sizes,
    // none above 1.32% of the circle. layout: for each W a coalition may
    // choose, 1 to 600 by one key's weight, the maker of 50 meets a roster
    // slot of day N0 + 2, while a hash of the slot mod W dodges it at the
    // 84th. split: an account's roster slots don't move with how it splits
    // its weight over keys; walked by keyId they would.
    let v = vectors();
    let x = liveness(&v);
    let w = World::new(&v, &[]);
    let epd = 360;
    for p in arr(&x["points"]) {
        let d = n(&p["day"]) - u64::from(w.n0);
        let mut pts: Vec<u64> =
            (d * epd..(d + 1) * epd).step_by(4).map(|e| committees::roster_slot_point(&w.nid, e)).collect();
        pts.sort_unstable();
        let mut gaps: Vec<u128> = pts.windows(2).map(|q| u128::from(q[1] - q[0])).collect();
        gaps.push(u128::from(pts[0]) + (1u128 << 64) - u128::from(*pts.last().unwrap()));
        let sizes: std::collections::BTreeSet<u128> = gaps.iter().copied().collect();
        let max = (gaps.iter().max().unwrap() * 10_000) >> 64;
        assert_eq!(
            (pts.len() as u64, sizes.len() as u64, max as u64),
            (n(&p["points"]), n(&p["gapSizes"]), n(&p["maxGapPer10000"]))
        );
    }
    // layout
    let lay = &x["layout"];
    let slots: Vec<u64> = arr(&lay["slots"]).iter().map(n).collect();
    let d2 = w.n0 + 2;
    let e3 = w.sched.epoch(slots[0]).unwrap();
    assert_eq!(slots, (e3..e3 + 360).step_by(4).map(|e| w.first(e)).collect::<Vec<_>>());
    assert_eq!(w.day(slots[0]), d2);
    let roster: Vec<(u64, B32, B32, Json)> = arr(&lay["roster"])
        .iter()
        .map(|e| (n(&e["testKey"]), b32(&e["keyId"]), b32(&e["account"]), e["weight"].clone()))
        .collect();
    let key_ids: BTreeMap<u64, B32> = roster.iter().map(|(k, id, ..)| (*k, *id)).collect();
    let maker = n(&lay["maker"]);
    let s = State::new();
    let choices: Vec<u64> = arr(&lay["choices"]).iter().map(n).collect();
    assert_eq!(choices, (1..=600).collect::<Vec<_>>());
    let hits: Vec<u64> = arr(&lay["rosterSlotsOfMaker"]).iter().map(n).collect();
    // A hashed roster slot (mutation ROSTER_SLOT_HASHED) would read
    // H("6529.ChainRosterSlot.v1", NETWORK_ID, uint64 s) mod W.
    let hashed: Vec<B32> = arr(&lay["slotHashes"]).iter().map(b32).collect();
    assert_eq!(hashed, slots.iter().map(|&s| slot_hash(&w.nid, s)).collect::<Vec<_>>());
    // A seeded roster slot (mutation ROSTER_SLOT_SEEDED) would read the
    // proposer's hash of the slot's seed mix. The case's world holds the
    // genesis state's RandaoState alone, so every slot's epoch, past 2,
    // reads its running mix, the anchor's: chain-exec's seed_mix and
    // proposer_hash over the genesis registration records give each of the
    // vector's 90 (the reference, `layout.seededHashes`).
    let genesis = genesis_state(&v);
    let seeded_of = |s: u64| {
        let mix = committees::seed_mix(&genesis, w.sched.epoch(s).unwrap()).unwrap();
        committees::proposer_hash(&w.nid, s, &mix)
    };
    let seeded: Vec<B32> = slots.iter().map(|&s| seeded_of(s)).collect();
    assert_eq!(arr(&lay["seededHashes"]).iter().map(b32).collect::<Vec<_>>(), seeded, "layout's seeded hashes");
    let mut dodge = None;
    for (x_w, want) in choices.iter().zip(&hits) {
        let mut es: Vec<(u64, B32, B32, u64)> =
            roster.iter().map(|(k, id, a, wt)| (*k, *id, *a, if wt == "x" { *x_w } else { n(wt) })).collect();
        es.sort_by_key(|e| e.1);
        let mut l = Lists::default();
        l.put(d2, &es);
        let total: u64 = es.iter().map(|e| e.3).sum();
        let mk = es.iter().position(|e| e.0 == maker).unwrap() as u32;
        let got = slots
            .iter()
            .filter(|&&sl| {
                let d = committees::draw(&s, &w.cx(sl, &l), sl).unwrap();
                assert!(d.roster_slot && d.w == total);
                d.index == mk
            })
            .count();
        assert_eq!(got as u64, *want, "x {x_w}");
        // The refuted design: a hash of the slot, mod W, walked by account.
        let mut order: Vec<u32> = (0..es.len() as u32).collect();
        order.sort_by_key(|&i| (es[i as usize].2, es[i as usize].1));
        let by_account = |r| committees::walk(order.iter().map(|&i| (i, es[i as usize].3)), r).unwrap().0;
        if dodge.is_none() && hashed.iter().all(|h| by_account(committees::hash_mod(h, total)) != mk) {
            dodge = Some(*x_w);
        }
    }
    assert_eq!(
        (hits.iter().min(), hits.iter().max()),
        (Some(&n(&lay["fewestRosterSlots"])), Some(&n(&lay["mostRosterSlots"])))
    );
    assert_eq!(dodge, Some(n(&lay["hashDodgesAtX"])));
    // split
    let sp = &x["split"];
    // split's slots are layout's, and its hashes the same chain-exec ones.
    assert_eq!(arr(&sp["slots"]).iter().map(n).collect::<Vec<_>>(), slots, "split's slots");
    assert_eq!(arr(&sp["slotHashes"]).iter().map(b32).collect::<Vec<_>>(), hashed, "split's slot hashes");
    assert_eq!(arr(&sp["seededHashes"]).iter().map(b32).collect::<Vec<_>>(), seeded, "split's seeded hashes");
    let a = b32(&sp["account"]);
    let others: Vec<(u64, B32, B32, u64)> = arr(&sp["others"])
        .iter()
        .map(|o| (n(&o["testKey"]), key_ids[&n(&o["testKey"])], b32(&o["account"]), n(&o["weight"])))
        .collect();
    let splits = arr(&sp["splits"]);
    assert_eq!(splits.len(), 5);
    let mut by_key_counts = std::collections::BTreeSet::new();
    for c in splits {
        let weights: Vec<u64> = arr(&c["split"]).iter().map(n).collect();
        let ids: Vec<B32> = arr(&c["keyIds"]).iter().map(b32).collect();
        assert_eq!((weights.iter().sum::<u64>(), ids.len()), (60, weights.len()));
        let mut es = others.clone();
        es.extend(ids.iter().zip(&weights).enumerate().map(|(i, (id, wt))| (7 + i as u64, *id, a, *wt)));
        es.sort_by_key(|e| e.1);
        let mut l = Lists::default();
        l.put(d2, &es);
        let (mut mine, mut by_key) = (Vec::new(), 0);
        for &sl in &slots {
            let d = committees::draw(&s, &w.cx(sl, &l), sl).unwrap();
            if d.entry.account == a {
                mine.push(sl);
            }
            let (i, _) = committees::walk((0..).zip(es.iter().map(|e| e.3)), d.r).unwrap();
            by_key += u64::from(es[i as usize].2 == a);
        }
        assert_eq!(mine, arr(&c["rosterSlots"]).iter().map(n).collect::<Vec<_>>(), "split {weights:?}");
        assert_eq!(by_key, n(&c["byKeyIdCount"]), "split {weights:?}");
        by_key_counts.insert(by_key);
    }
    assert!(by_key_counts.len() > 1, "walked by keyId, the split would move them");
}

/// Runs epoch processing for each epoch of `steps` as the reference's
/// raiseP and warmUp do: Participation[c - 1] and [c] carry `keys`' votes
/// on each side of it. Returns the state after each step.
fn processing_steps<'a>(
    w: &World,
    l: &Lists,
    s: &mut State,
    keys: &[u64],
    steps: &'a [Json],
    mut each: impl FnMut(&'a Json, &mut State),
) {
    let votes = |s: &mut State, e: u64| {
        let bits = l.bits(w.day(w.first(e)), keys);
        typed::put(s, &keys::participation(e), &Participation { bits }).unwrap();
    };
    for step in steps {
        let c = n(&step["epoch"]);
        votes(s, c - 1);
        let first = w.first(c);
        ffg::epoch_processing(s, &w.cx(first, l), c, first).unwrap();
        votes(s, c);
        each(step, s);
    }
}

#[test]
fn raising_p() {
    // An entry at N0 + 3, epoch 1,080, raises P to 8: the floor keeps from
    // c - 11, but 1,079's deleted below 1,072, so 1,080 to 1,082 draw the
    // roster and 1,083 on the eligible entries, over 1,072 to 1,079.
    let v = vectors();
    let x = &liveness(&v)["raiseP"];
    let w = World::new(&v, &[(3, 3, vec![(0x040C, 8u16.to_be_bytes().to_vec())])]);
    let l = Lists::of(&x["rosters"]);
    let keys: Vec<u64> = arr(&x["votesEachEpoch"]).iter().map(n).collect();
    let steps = arr(&x["steps"]);
    let e3 = n(&steps[0]["epoch"]) + 2;
    assert_eq!(w.first(e3), 3 * 2_880);
    let mut s = State::new();
    set_oldest(&mut s, e3 - 9);
    for e in e3 - 9..e3 - 3 {
        typed::put(&mut s, &keys::participation(e), &Participation { bits: l.bits(w.day(w.first(e)), &keys) }).unwrap();
    }
    let mut rules = Vec::new();
    processing_steps(&w, &l, &mut s, &keys, steps, |step, s| {
        let c = n(&step["epoch"]);
        let r = w.rules(c);
        assert_eq!(u64::from(r.proposer_window()), n(&step["proposerWindowEpochs"]), "epoch {c}");
        assert_eq!(oldest(s), n(&step["oldestEpoch"]), "epoch {c}: oldestEpoch");
        let first = w.first(c);
        let el = committees::eligibility(s, &w.cx(first, &l), first).unwrap();
        assert_eq!(el.window, window_of(&step["window"]), "epoch {c}: window");
        let rule = if el.eligible.is_some() { "eligible" } else { "roster" };
        assert_eq!(rule, step["rule"].as_str().unwrap(), "epoch {c}: rule");
        rules.push(rule);
    });
    assert_eq!(rules, ["eligible", "eligible", "roster", "roster", "roster", "eligible", "eligible", "eligible"]);
}

/// A BLS that verifies every counted signature: raiseI's late vote runs
/// VOTES' writes as checked, and its checks need signatures, which 8.3's own
/// vectors cover (`spec_consensus.rs`, real BLS).
struct Verified;

impl chain_exec::consensus::Bls for Verified {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        true
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> chain_exec::consensus::Counted {
        chain_exec::consensus::Counted::Verifies
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        Some([0; 48])
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> chain_exec::consensus::Counted {
        chain_exec::consensus::Counted::Verifies
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

#[test]
fn raising_i() {
    // 8.4 (the draft rules lines 51516-51536, draft B's,
    // vector raiseI): an entry at N0 + 3, epoch 1,080, raises
    // voteInclusionEpochs from 2 to 10, P 4. Processing for 1,079 deleted
    // 1,071's record (its floor 1,072); from 1,080 the floor is c - 15 and
    // oldestEpoch stays 1,072 until it passes. 1,071 is includable again at
    // 1,080 alone (1,071 + 10 > 1,080). A late vote of the three late keys
    // for 1,071, through votes::apply as a block at 1,080's second slot
    // would run it, finds no record: three first inclusions of w 0, no FFG
    // weight, Finality unchanged, no lastVoteMs. Its record lies below
    // oldestEpoch, and epoch processing, deleting from oldestEpoch up,
    // keeps it through 1,091. The windows of 1,080 to 1,086 are not wholly
    // kept and draw the roster; from 1,087 the eligible entries, never
    // over 1,071.
    //
    // The vote's slot: the vector's late vote is at 1,071's fourth slot,
    // the reference running VOTES' writes on its pairs alone. Here each
    // late key signs in the slot whose committee holds it under this
    // test's seed mixes, one item a slot, every check of 8.3 run; the
    // record and the first inclusions are the vector's.
    let v = vectors();
    let x = &liveness(&v)["raiseI"];
    let w = World::new(&v, &[(3, 3, vec![(0x0404, 10u16.to_be_bytes().to_vec())])]);
    let l = Lists::of(&x["rosters"]);
    let keys: Vec<u64> = arr(&x["votesEachEpoch"]).iter().map(n).collect();
    let late: Vec<u64> = arr(&x["lateVoteKeys"]).iter().map(n).collect();
    let reopened = n(&x["reopenedEpoch"]);
    let steps = arr(&x["steps"]);
    let e3 = n(&steps[0]["epoch"]) + 2;
    assert_eq!((e3, reopened, w.first(e3)), (1_080, e3 - 9, 3 * 2_880));
    assert_eq!(w.rules(e3 - 1).vote_inclusion_epochs, 2);
    let mut s = State::new();
    set_oldest(&mut s, reopened);
    let others: Vec<u64> = keys.iter().copied().filter(|k| !late.contains(k)).collect();
    for e in reopened..e3 - 3 {
        let ks = if e == reopened { &others } else { &keys };
        typed::put(&mut s, &keys::participation(e), &Participation { bits: l.bits(w.day(w.first(e)), ks) }).unwrap();
    }
    put_mixes(&mut s, &(e3 - 11..e3 + 14).map(|e| (e, [e as u8; 32])).collect::<Vec<_>>());
    // The late vote's roster: the Roster record of 1,071's day, whose root
    // the vote names (8.3 check 4), and the late keys' entries.
    let day = w.day(w.first(reopened));
    let roster_root = [0x71; 32];
    typed::put(&mut s, &keys::roster(day), &typed::Roster { roster_root, ..typed::Roster::default() }).unwrap();
    let roster = l.list(day);
    let late_index: Vec<u32> =
        (0..).zip(roster).filter(|(_, e)| late.contains(&l.key(&e.key_id))).map(|(i, _)| i).collect();
    let pairs: Vec<(u64, u64)> = arr(&x["lateVote"]["pairs"]).iter().map(|p| (n(&p[0]), n(&p[1]))).collect();
    assert_eq!(pairs, late_index.iter().map(|&i| (u64::from(i), 1)).collect::<Vec<_>>(), "the late keys' entries");
    let mut late_votes = 0;
    processing_steps(&w, &l, &mut s, &keys, steps, |step, s| {
        let c = n(&step["epoch"]);
        let first = w.first(c);
        let r = w.rules(c);
        if c == e3 {
            assert!(!records::exists(&*s, &keys::participation(reopened)).unwrap(), "deleted at 1,079");
            let bcx = Cx8 { bls: &Verified, ..w.cx(first + 1, &l) };
            let draw = committees::EpochDraw::of(&*s, &bcx, w.first(reopened)).unwrap();
            let mut items = Vec::new();
            for (j, cs) in draw.committees().iter().enumerate() {
                let slot = w.first(reopened) + j as u64;
                let covered: u16 = (0..cs.len())
                    .filter(|&ci| cs[ci].iter().any(|i| late_index.contains(i)))
                    .fold(0, |b, ci| b | (1u16 << ci));
                if covered == 0 {
                    continue;
                }
                let counts = (0..cs.len())
                    .filter(|ci| (covered >> ci) & 1 == 1)
                    .flat_map(|ci| cs[ci].iter().map(|i| u16::from(late_index.contains(i))))
                    .collect();
                let vote = chain_tx::consensus::ChainVote {
                    slot,
                    head: [0x48; 32],
                    source: chain_tx::consensus::ChainCheckpoint { epoch: reopened - 1, root: [0x70; 32] },
                    target: chain_tx::consensus::ChainCheckpoint { epoch: reopened, root: [0x71; 32] },
                    roster_root,
                };
                items.push(chain_tx::consensus::VoteItem { vote, committees: covered, counts, signature: [0; 96] });
            }
            let before = typed::get::<Finality, _>(&*s, &keys::finality()).unwrap();
            let ran = chain_exec::consensus::votes::apply(s, &bcx, &items, &mut Default::default()).unwrap().unwrap();
            let mut firsts: Vec<(u32, B32, u64)> = ran.first.iter().map(|f| (f.index, f.key_id, f.w)).collect();
            firsts.sort_unstable();
            let want: Vec<(u32, B32, u64)> = arr(&x["lateVote"]["firstIncluded"])
                .iter()
                .zip(&late_index)
                .map(|(f, &i)| (i, b32(&f[1]), n(&f[2])))
                .collect();
            assert_eq!(firsts, want, "the late vote: three first inclusions of w 0");
            assert!(ran.ffg.is_empty() && ran.active.is_empty(), "no FFG weight, no lastVoteMs");
            assert_eq!(typed::get::<Finality, _>(&*s, &keys::finality()).unwrap(), before, "Finality unchanged");
            assert_eq!(before.oldest_epoch, n(&x["lateVote"]["oldestEpoch"]));
            assert!(before.oldest_epoch > reopened, "the record lies below oldestEpoch");
            late_votes = items.len();
        }
        assert_eq!(u64::from(r.vote_inclusion_epochs), n(&step["voteInclusionEpochs"]), "epoch {c}");
        assert_eq!(oldest(s), n(&step["oldestEpoch"]), "epoch {c}: oldestEpoch");
        assert_eq!(
            reopened + u64::from(r.vote_inclusion_epochs) > c,
            step["reopenedIncludable"].as_bool().unwrap(),
            "epoch {c}: 1,071 includable"
        );
        let part = records::exists(&*s, &keys::participation(reopened))
            .unwrap()
            .then(|| typed::get::<Participation, _>(&*s, &keys::participation(reopened)).unwrap().bits);
        let want = step["reopenedRecord"].as_str().map(|h| unhex(h).unwrap());
        assert_eq!(part, want, "epoch {c}: 1,071's record");
        let el = committees::eligibility(s, &w.cx(first, &l), first).unwrap();
        assert_eq!(el.window, window_of(&step["window"]), "epoch {c}: window");
        let rule = if el.eligible.is_some() { "eligible" } else { "roster" };
        assert_eq!(rule, step["rule"].as_str().unwrap(), "epoch {c}: rule");
        // From the raise on, no window reads the reopened record.
        if let Some((lo, _)) = el.window.filter(|_| c >= e3) {
            assert!(lo > reopened, "epoch {c}: no window reads 1,071");
        }
    });
    assert!(late_votes >= 1);
    assert_eq!(steps.len(), 14);
    assert_eq!(n(&steps.last().unwrap()["epoch"]), e3 + 11);
}

#[test]
fn a_gap_writes_checkpoints_from_the_floor() {
    // Under rule version 2 a block at epoch 700 after a parent at 690
    // writes 699 and 700; under rule version 3 one at 1,080 after a parent
    // at 1,070 writes 1,073 to 1,080.
    let v = vectors();
    let w = World::new(&v, &[]);
    let l = Lists::default();
    let cases = arr(&liveness(&v)["gap"]);
    assert_eq!(cases.len(), 2);
    for c in cases {
        let (p, s) = (n(&c["parentSlot"]), n(&c["slot"]));
        let cx = Cx8 { parent_slot: p, ..w.cx(s, &l) };
        assert_eq!(u64::from(w.sched.rules_at(s).unwrap().version), n(&c["ruleVersion"]), "slot {s}");
        let got = ffg::slot_epochs(&cx).unwrap().written;
        assert_eq!(got, arr(&c["checkpoints"]).iter().map(n).collect::<Vec<_>>(), "slot {s}");
    }
}

#[test]
fn the_warm_up() {
    // Rule version 3 from epoch 720: epoch processing keeps rule version
    // 1's records (from c - 1) until 719, then the window's (from c - 7),
    // deleting none from 720 to 725; 720 to 724 draw the roster, 725 on
    // the eligible entries, its window 718 to 721 across the day boundary;
    // 720's and 724's first slots are roster slots.
    let v = vectors();
    let x = &liveness(&v)["warmUp"];
    let w = World::new(&v, &[]);
    let l = Lists::of(&x["rosters"]);
    let keys: Vec<u64> = arr(&x["votesEachEpoch"]).iter().map(n).collect();
    let steps = arr(&x["steps"]);
    let v3 = n(&liveness(&v)["values"]["ruleVersion3Epoch"]);
    assert_eq!(n(&steps[0]["epoch"]), v3 - 6);
    let mut s = State::new();
    set_oldest(&mut s, v3 - 7);
    let mut slots = 0;
    processing_steps(&w, &l, &mut s, &keys, steps, |step, s| {
        let c = n(&step["epoch"]);
        let first = w.first(c);
        assert_eq!(u64::from(w.sched.rules_at(first).unwrap().version), n(&step["ruleVersion"]), "epoch {c}");
        assert_eq!(oldest(s), n(&step["oldestEpoch"]), "epoch {c}: oldestEpoch");
        let kept: Vec<u64> =
            (v3 - 12..=c).filter(|&e| records::exists(&*s, &keys::participation(e)).unwrap()).collect();
        let want: Vec<u64> = arr(&step["participationKept"]).iter().map(n).collect();
        assert_eq!([kept[0], *kept.last().unwrap()], want[..], "epoch {c}: the Participation records kept");
        assert_eq!(kept.len() as u64, want[1] - want[0] + 1, "epoch {c}: every epoch between");
        let el = committees::eligibility(s, &w.cx(first, &l), first).unwrap();
        assert_eq!(el.window, window_of(&step["window"]), "epoch {c}: window");
        let rule = if el.eligible.is_some() { "eligible" } else { "roster" };
        assert_eq!(rule, step["rule"].as_str().unwrap(), "epoch {c}: rule");
        let ss = arr(&step["slots"]);
        put_mixes(s, &[(c - 2, b32(&ss[0]["seedMix"]))]);
        for sl in ss {
            let d = check_slot("warmUp", sl, &w, &l, s);
            assert_eq!(
                d.roster_slot,
                c >= v3 && c.is_multiple_of(4) && n(&sl["slot"]) == first,
                "slot {}",
                n(&sl["slot"])
            );
            slots += 1;
        }
    });
    assert_eq!(slots, 14 * 8);
}

#[test]
fn the_roster_slots_hashes_and_the_refuted_designs() {
    // Every roster slot of every case gives seededHash and slotHash (the
    // draws above check each against chain-exec's own). Walked as the
    // real draw walks, each refuted design moves some roster slot's
    // proposer, so a replay of the vector catches either mutation:
    // ROSTER_SLOT_SEEDED by seededHash mod W, ROSTER_SLOT_HASHED by
    // slotHash mod W.
    let v = vectors();
    let x = liveness(&v);
    let w = World::new(&v, &[]);
    let mut slots: Vec<(String, &Json, Lists)> = Vec::new();
    for (i, e) in arr(&x["main"]["epochs"]).iter().enumerate() {
        for sl in arr(&e["slots"]) {
            slots.push((format!("main epoch {i}"), sl, Lists::of(&x["main"]["rosters"])));
        }
    }
    for sl in arr(&x["lockIn"]["firstEpoch"]["slots"]).iter().chain(arr(&x["lockIn"]["rosterSlots"])) {
        slots.push(("lockIn".into(), sl, Lists::of(&x["lockIn"]["rosters"])));
    }
    for st in arr(&x["warmUp"]["steps"]) {
        for sl in arr(&st["slots"]) {
            slots.push(("warmUp".into(), sl, Lists::of(&x["warmUp"]["rosters"])));
        }
    }
    let (mut roster_slots, mut seeded, mut hashed) = (0, 0, 0);
    for (at, sl, l) in &slots {
        let slot = n(&sl["slot"]);
        if sl["rosterSlot"] != true {
            continue;
        }
        roster_slots += 1;
        let mix = b32(&sl["seedMix"]);
        assert_eq!(b32(&sl["seededHash"]), committees::proposer_hash(&w.nid, slot, &mix), "{at} slot {slot}");
        assert_eq!(b32(&sl["slotHash"]), slot_hash(&w.nid, slot), "{at} slot {slot}");
        let real = u32::try_from(n(&sl["index"])).unwrap();
        let (s, h) = refuted(sl, l.list(w.day(slot)));
        seeded += usize::from(s != real);
        hashed += usize::from(h != real);
    }
    // 10 roster slots, 2 in main, 6 in lockIn (its first epoch's and the
    // walk's first, the same slot, twice), 2 in warmUp.
    assert_eq!(roster_slots, 10);
    assert!(seeded > 0 && hashed > 0, "seeded moves {seeded}, hashed {hashed}");
}

#[test]
fn the_mutations_the_vector_names() {
    // The reference's eleven mutations, each failing some case's
    // assertion; this release's own product mutants of each are run by hand
    // against this file (M3's review notes). draft C adds the last two,
    // each failing raiseI alone (`raising_i`): step 3 deleting from the
    // lowest record rather than oldestEpoch (SWEEP_BELOW_OLDEST, twin
    // `ffg::epoch_processing` deleting from 0), and VOTES writing no record
    // below oldestEpoch (SKIP_BELOW_OLDEST, twin `votes::apply` skipping
    // the write); and raiseI to WINDOW_AT_SEED's and RETENTION_V1's lists.
    let v = vectors();
    let ms = arr(&liveness(&v)["mutations"]);
    let names: Vec<&str> = ms.iter().map(|m| m["mutation"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "WINDOW_AT_SEED",
            "NO_HALF_FLOOR",
            "BITS_BY_INDEX",
            "RETENTION_V1",
            "NO_ROSTER_SLOT",
            "ROSTER_SLOT_SEEDED",
            "ROSTER_SLOT_HASHED",
            "ROSTER_SLOT_BY_KEY",
            "VIE_MAY_FALL",
            "SWEEP_BELOW_OLDEST",
            "SKIP_BELOW_OLDEST"
        ]
    );
    let fails = |name: &str| -> Vec<&str> {
        let m = ms.iter().find(|m| m["mutation"] == name).unwrap();
        arr(&m["fails"]).iter().map(|f| f["case"].as_str().unwrap()).collect()
    };
    assert_eq!(fails("SWEEP_BELOW_OLDEST"), ["raiseI"]);
    assert_eq!(fails("SKIP_BELOW_OLDEST"), ["raiseI"]);
    assert!(fails("WINDOW_AT_SEED").contains(&"raiseI") && fails("RETENTION_V1").contains(&"raiseI"));
    for m in ms {
        let fails = arr(&m["fails"]);
        assert!(fails.iter().any(|f| f["how"] != "a value differs"), "{}", m["mutation"]);
    }
}

/// The window's first epoch is 8.4's retention floor (D180). For every I and
/// P, `committees::window`'s first epoch and `ffg::retention_floor` are both
/// e - (I + P + 1), and an epoch below I + P + 1 has no window.
///
/// So `window`'s check `first >= oldest.max(retention_floor)` is the same as
/// `first >= oldest` for every input. Dropping the floor from it is an
/// equivalent mutant under this `retention_floor`, and no test can fail it.
/// The term guards a change to `retention_floor` itself. A floor above the
/// window's first epoch would delete the window's first records, and
/// `window` then falls back to rule version 1's draw rather than reading
/// them as no votes.
///
/// Each of these fails this test and `records_under_the_floor_are_never_read`:
/// - a floor raised to e - (I + P);
/// - rule version 1's c - max(I - 1, 1) in the P > 0 branch, RETENTION_V1's
///   twin;
/// - a floor lowered to e - (I + P + 2).
#[test]
fn the_window_starts_at_the_retention_floor() {
    let v = vectors();
    let w = World::new(&v, &[]);
    let r3 = w.rules(720).clone();
    assert_eq!((r3.version, r3.proposer_window()), (3, 4));
    let mut windows = 0;
    for i in [1u16, 2, 4] {
        for p in [1u16, 4, 8] {
            let mut r = r3.clone();
            r.vote_inclusion_epochs = i;
            r.proposer_window_epochs = p;
            assert_eq!(u64::from(r.proposer_window()), u64::from(p));
            let span = u64::from(i + p + 1);
            for e in 0..span + 40 {
                let at = format!("I {i} P {p} epoch {e}");
                let floor = ffg::retention_floor(&r, e);
                match committees::window(&r, e, 0) {
                    None => assert!(e < span && floor == 0, "{at}: a window from epoch I + P + 1 on"),
                    Some((first, last)) => {
                        assert_eq!((first, last), (e - span, e - span + u64::from(p) - 1), "{at}");
                        assert_eq!(first, floor, "{at}: the window starts at the floor");
                        // Kept with oldestEpoch at its first, not one above.
                        assert_eq!(committees::window(&r, e, first), Some((first, last)), "{at}");
                        assert_eq!(committees::window(&r, e, first + 1), None, "{at}");
                        windows += 1;
                    }
                }
            }
        }
    }
    assert_eq!(windows, 9 * 40);
}

/// Records under the retention floor are never read. Epoch 1,000, on day
/// N0 + 2 at I 2 and P 4, has its window from the floor: 993 to 996.
/// Finality's oldestEpoch is 980, below the floor, so epoch processing
/// would not yet have deleted the records under it.
/// - In the window only key 4 votes. 2V = 800 <= W = 1,000, so the draw is
///   rule version 1's.
/// - Key 3 votes in every epoch from 985 to 992, and each has a Checkpoint.
///   Read, those records would make V 700 and move the draw to the
///   eligible entries, as they do when one of them lies in the window.
///
/// Neither the eligibility nor any slot's draw moves for them. The floor
/// mutants fail this test at its first check, the literal (2, 4, 993); the
/// rest shows what the floor keeps out.
#[test]
fn records_under_the_floor_are_never_read() {
    let v = vectors();
    let w = World::new(&v, &[]);
    let e = 1_000;
    let first = w.first(e);
    let r = w.rules(e);
    let floor = ffg::retention_floor(r, e);
    assert_eq!((r.vote_inclusion_epochs, r.proposer_window(), floor), (2, 4, 993));
    let day = w.day(first);
    let word = |b: u8, n: u8| {
        let mut x = [0u8; 32];
        x[0] = b;
        x[31] = n;
        x
    };
    let mut l = Lists::default();
    let es: Vec<(u64, B32, B32, u64)> =
        (1..=4u8).map(|n| (u64::from(n), word(0x4b, n), word(0xac, n), 100 * u64::from(n))).collect();
    l.put(day, &es);
    // The window's records, the seed mix and oldestEpoch, then `under`:
    // the epochs whose records add key 3's vote and a Checkpoint.
    let state = |under: &[u64]| {
        let mut s = State::new();
        for v in floor..floor + 4 {
            typed::put(&mut s, &keys::participation(v), &Participation { bits: l.bits(day, &[4]) }).unwrap();
        }
        for &v in under {
            typed::put(&mut s, &keys::participation(v), &Participation { bits: l.bits(day, &[3, 4]) }).unwrap();
            typed::put(&mut s, &keys::checkpoint(v), &typed::Checkpoint { root: [v as u8; 32] }).unwrap();
        }
        put_mixes(&mut s, &[(e - 2, [7; 32])]);
        set_oldest(&mut s, 980);
        s
    };
    let under: Vec<u64> = (985..floor).collect();
    let (bare, full) = (state(&[]), state(&under));
    let el = committees::eligibility(&full, &w.cx(first, &l), first).unwrap();
    assert_eq!(el.window, Some((floor, floor + 3)), "the window starts at the floor");
    assert_eq!(el.seen, Some(vec![word(0x4b, 4)]), "key 3's votes under the floor are not seen");
    assert_eq!(el.eligible, None, "2V = 800 <= W: rule version 1's draw");
    assert_eq!(el, committees::eligibility(&bare, &w.cx(first, &l), first).unwrap());
    for slot in first..first + 8 {
        let d = committees::draw(&full, &w.cx(slot, &l), slot).unwrap();
        assert_eq!(d, committees::draw(&bare, &w.cx(slot, &l), slot).unwrap(), "slot {slot}");
        assert_eq!(d.v, None, "slot {slot}");
    }
    // The same records in the window move the draw: V 700, eligible.
    let inside = state(&[floor + 1]);
    let el = committees::eligibility(&inside, &w.cx(first, &l), first).unwrap();
    assert_eq!(el.eligible, Some((vec![2, 3], 700)), "key 3's vote read in the window");
}

/// Vector `"8".proposerBackup` (the reference's
/// `vectors_backup`): proposerLiveness's worlds with rule version 4 from
/// day N0 + 3, epoch 1,080, at backupDelayMs `delay`.
fn backup_world(v: &Json, delay: u32) -> World {
    World::new(v, &[(3, 4, vec![(chain_tx::params::BACKUP_DELAY_MS, delay.to_be_bytes().to_vec())])])
}

fn backup_vectors(v: &Json) -> &Json {
    &v["8"]["proposerBackup"]
}

/// One `proposerBackup` case: each epoch's day, seed mix, seen keys and
/// eligible entries, and each slot's proposer and backup against
/// `committees::draw`. A backup's set is computed here apart from the
/// draw: the entries whose key the window saw voting, or the whole roster
/// with none seen, less the proposer's account, as test keys by keyId; its
/// weight is V_b, and h is `backup_hash` of the slot's seed mix. Both
/// makers' keys pass the header's maker check, the backup at rank 1.
/// Returns (slots, slots with a backup).
fn check_backup_case(at: &str, c: &Json, w: &World) -> (usize, usize) {
    let l = Lists::of(&c["rosters"]);
    let epochs = arr(&c["epochs"]);
    let mut s = state(&c["participation"], &epoch_mixes(epochs));
    let (mut slots, mut backups) = (0, 0);
    for x in epochs {
        let e = n(&x["epoch"]);
        let first = w.first(e);
        assert_eq!(u64::from(w.day(first)), n(&x["day"]), "{at} epoch {e}: day");
        set_oldest(&mut s, n(&x["oldestEpoch"]));
        let mix = b32(&x["seedMix"]);
        assert_eq!(committees::seed_mix(&s, e).unwrap(), mix, "{at} epoch {e}: seedMix");
        let el = committees::eligibility(&s, &w.cx(first, &l), first).unwrap();
        let roster = l.list(w.day(first));
        let seen = el.seen.as_ref().map(|ks| {
            let mut t: Vec<u64> = ks.iter().map(|k| l.key(k)).collect();
            t.sort_unstable();
            t
        });
        let want = (!x["seen"].is_null()).then(|| arr(&x["seen"]).iter().map(n).collect::<Vec<u64>>());
        assert_eq!(seen, want, "{at} epoch {e}: seen");
        let eligible = el
            .eligible
            .as_ref()
            .map(|(idx, _)| idx.iter().map(|&i| l.key(&roster[i as usize].key_id)).collect::<Vec<u64>>());
        let want = (!x["eligible"].is_null()).then(|| arr(&x["eligible"]).iter().map(n).collect::<Vec<u64>>());
        assert_eq!(eligible, want, "{at} epoch {e}: eligible");
        let seen_ids = el.seen.clone().unwrap_or_default();
        for (j, sl) in arr(&x["slots"]).iter().enumerate() {
            let slot = n(&sl["slot"]);
            assert_eq!(slot, first + j as u64, "{at} epoch {e}: its slots in order");
            let cx = w.cx(slot, &l);
            let d = committees::draw(&s, &cx, slot).unwrap();
            assert_eq!(
                (d.roster_slot, u64::from(d.index), d.entry.key_id),
                (sl["rosterSlot"].as_bool().unwrap(), n(&sl["proposerIndex"]), b32(&sl["proposerKeyId"])),
                "{at} slot {slot}: (rosterSlot, proposerIndex, proposerKeyId)"
            );
            assert_eq!(randao::maker(&s, &cx, slot, &d.entry.key_id).unwrap(), Some((d.entry, randao::RANK_PROPOSER)));
            let want = &sl["backup"];
            let Some(b) = d.backup else {
                assert!(want.is_null(), "{at} slot {slot}: a backup, the vector says");
                assert_eq!(committees::makers(&s, &cx, slot).unwrap(), (d.entry, None), "{at} slot {slot}");
                slots += 1;
                continue;
            };
            assert!(!want.is_null(), "{at} slot {slot}: no backup, the vector says");
            assert_ne!(slot, first, "{at} slot {slot}: no backup at an epoch's first slot");
            assert_eq!(
                (b.h, b.v, b.r, u64::from(b.index), b.entry.key_id, b.offset),
                (
                    b32(&want["h"]),
                    n(&want["V"]),
                    n(&want["r"]),
                    n(&want["index"]),
                    b32(&want["keyId"]),
                    n(&want["draw"])
                ),
                "{at} slot {slot}: the backup's (h, V, r, index, keyId, draw)"
            );
            assert_eq!(b.h, committees::backup_hash(&w.nid, slot, &mix), "{at} slot {slot}: h");
            let voted: Vec<usize> = (0..roster.len()).filter(|&i| seen_ids.contains(&roster[i].key_id)).collect();
            let base = if voted.is_empty() { (0..roster.len()).collect() } else { voted };
            let set: Vec<usize> = base.into_iter().filter(|&i| roster[i].account != d.entry.account).collect();
            assert_eq!(
                set.iter().map(|&i| l.key(&roster[i].key_id)).collect::<Vec<u64>>(),
                arr(&want["set"]).iter().map(n).collect::<Vec<u64>>(),
                "{at} slot {slot}: the backup's set"
            );
            assert_eq!(set.iter().map(|&i| roster[i].weight).sum::<u64>(), b.v, "{at} slot {slot}: V_b");
            assert_ne!(b.entry.account, d.entry.account, "{at} slot {slot}: never the proposer's account");
            assert_eq!(roster[b.index as usize], b.entry, "{at} slot {slot}");
            assert_eq!(committees::makers(&s, &cx, slot).unwrap(), (d.entry, Some(b.entry)), "{at} slot {slot}");
            assert_eq!(randao::maker(&s, &cx, slot, &b.entry.key_id).unwrap(), Some((b.entry, randao::RANK_BACKUP)));
            // Past the maker check, the reveal: no BLS here.
            assert_eq!(randao::check_header(&s, &cx, &b.entry.key_id, &[0; 96]).unwrap(), Err(Invalid::Reveal));
            slots += 1;
            backups += 1;
        }
    }
    (slots, backups)
}

#[test]
fn the_backups_values() {
    // values: rule version 4's entry, backupDelayMs 15,000, from epoch
    // 1,080, the first of day N0 + 3, rule version 3 before it; the tag.
    let v = vectors();
    let x = &backup_vectors(&v)["values"];
    let delay = n(&x["backupDelayMs"]) as u32;
    assert_eq!(chain_tx::schedule::RULE_V4_ENTRY, [(chain_tx::params::BACKUP_DELAY_MS, delay)]);
    let w = backup_world(&v, delay);
    let e4 = n(&x["ruleVersion4Epoch"]);
    assert_eq!((w.rules(e4).version, w.rules(e4).backup_delay()), (4, 15_000));
    assert_eq!((w.rules(e4 - 1).version, w.rules(e4 - 1).backup_delay()), (3, 0));
    assert_eq!(w.day(w.first(e4)), w.n0 + 3);
    let tag = x["tag"].as_str().unwrap();
    let (slot, mix) = (8_641, [7; 32]);
    assert_eq!(
        committees::backup_hash(&w.nid, slot, &mix),
        Abi::tagged(tag).bytes32(&w.nid).uint(slot.into()).bytes32(&mix).hash()
    );
    // The roster slot moves to the epoch's second slot from rule version 4.
    assert_eq!(committees::roster_slot_at(w.rules(e4), w.first(e4)), w.first(e4) + 1);
    assert_eq!(committees::roster_slot_at(w.rules(e4 - 4), w.first(e4 - 4)), w.first(e4 - 4));
}

#[test]
fn the_backups_main_case() {
    // Rule version 3's epochs 1,076 and 1,079, then rule version 4's 1,080
    // to 1,084: no backup before rule version 4 or at an epoch's first
    // slot; 1,084's roster slot, its second slot, with a backup. Keys that
    // never vote, and an account of two keys, refused as makers at the
    // slots the vector names: neither proposer nor backup.
    let v = vectors();
    let x = &backup_vectors(&v)["main"];
    let w = backup_world(&v, 15_000);
    let (slots, backups) = check_backup_case("main", x, &w);
    assert_eq!(slots, 56);
    assert_eq!(backups, 5 * 7, "every slot of rule version 4's epochs but their first");
    let roster_slots: Vec<u64> = arr(&x["epochs"])
        .iter()
        .flat_map(|e| arr(&e["slots"]))
        .filter(|s| s["rosterSlot"] == true)
        .map(|s| n(&s["slot"]))
        .collect();
    assert_eq!(roster_slots, [8 * 1_076, 8 * 1_080 + 1, 8 * 1_084 + 1]);
    let l = Lists::of(&x["rosters"]);
    let epochs = arr(&x["epochs"]);
    let mut s = state(&x["participation"], &epoch_mixes(epochs));
    let refusals = arr(&x["refusals"]);
    assert_eq!(refusals.len(), 4);
    for r in refusals {
        let slot = n(&r["slot"]);
        let e = w.sched.epoch(slot).unwrap();
        let ep = epochs.iter().find(|x| n(&x["epoch"]) == e).unwrap();
        set_oldest(&mut s, n(&ep["oldestEpoch"]));
        let cx = w.cx(slot, &l);
        let refused = b32(&r["proposerKeyId"]);
        assert_eq!(
            randao::check_header(&s, &cx, &refused, &[0; 96]).unwrap(),
            Err(Invalid::NotProposer),
            "slot {slot}"
        );
        let reject = Invalid::NotProposer.reject().unwrap();
        assert_eq!(
            (u64::from(reject.code), u64::from(reject.detail), Some(chain_tx::codes::name(reject.code))),
            (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"]), r["refusal"]["name"].as_str()),
            "slot {slot}"
        );
        let (p, b) = committees::makers(&s, &cx, slot).unwrap();
        assert!(p.key_id != refused && b.is_none_or(|b| b.key_id != refused), "slot {slot}");
    }
}

#[test]
fn the_backups_other_cases() {
    // delayZero: backupDelayMs 0, no backup at any slot. halfFloor: the
    // seen entries are the set below the half floor too (half) as above it
    // (aboveHalf). accountOnly: the only keys seen are the proposer's
    // account's, so no backup, the whole roster never taken in their
    // place. noWindow: nobody seen, the whole roster less the proposer's
    // account.
    let v = vectors();
    let x = backup_vectors(&v);
    let w = backup_world(&v, 0);
    assert_eq!(check_backup_case("delayZero", &x["delayZero"], &w), (8, 0));
    let w = backup_world(&v, 15_000);
    let cases = arr(&x["halfFloor"]);
    let names: Vec<&str> = cases.iter().map(|c| c["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["half", "aboveHalf"]);
    let got: Vec<(usize, usize)> =
        cases.iter().map(|c| check_backup_case(c["name"].as_str().unwrap(), c, &w)).collect();
    assert_eq!(got, [(8, 5), (8, 7)]);
    assert_eq!(check_backup_case("accountOnly", &x["accountOnly"], &w), (8, 0));
    assert_eq!(check_backup_case("noWindow", &x["noWindow"], &w), (8, 7));
}

#[test]
fn the_backups_mutations() {
    // The reference's mutations of the backup, each failing some case's
    // assertion that is not merely "a value differs".
    let v = vectors();
    let ms = arr(&backup_vectors(&v)["mutations"]);
    assert_eq!(ms.len(), 6);
    let names: Vec<&str> = ms.iter().map(|m| m["mutation"].as_str().unwrap()).collect();
    assert!(names.contains(&"BACKUP_SAME_ACCOUNT") && names.contains(&"BACKUP_OVER_ROSTER"), "{names:?}");
    for m in ms {
        let fails = arr(&m["fails"]);
        assert!(!fails.is_empty() && fails.iter().any(|f| f["how"] != "a value differs"), "{}", m["mutation"]);
    }
}
