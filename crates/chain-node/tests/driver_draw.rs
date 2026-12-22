//! The planner's draw against the spec's committee vectors (CHAIN-SPEC
//! 8.2, 8.9's `committees`, in chain-tx's copy): for each case and epoch,
//! the draw's key (the epoch's seedMix and its day's roster root) and its
//! plan (each own key's committee, position and the committee's size, every
//! slot of the epoch) are the vectors', and so are the proposers where the
//! vectors carry the roster's weights.
//!
//! - `log` (12 keys, the log rules): committees and proposers, its roster
//!   the ffgLog's day N0 list, whole.
//! - `launch` (24 keys) and `fewKeys` (5), under rule version 1's
//!   committee bounds: committees. Their vectors give the roster's root and
//!   size but no entries; committees are roster indices, so the draw reads
//!   them through a list of that size, and the proposers, which need each
//!   key's weight, are the `log` case's to check.
//! - `launch` epoch 5 draws from the running mix (`RandaoState.mix`), no
//!   block having reached epoch 3.

use std::collections::BTreeMap;

use chain_exec::consensus::{RosterEntry, RosterStore};
use chain_exec::error::ExecError;
use chain_exec::typed::{self, RandaoState, Roster};
use chain_node::driver::draw::{key_on, plan_on};
use chain_node::sm::forkchoice::{FixedClock, SlotClock, Values};
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use serde_json::Value;

const N0: u64 = 20_769;

fn vectors() -> Value {
    let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../chain-tx/vectors/spec/chain-spec-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn b48(v: &Value) -> [u8; 48] {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    let mut out = [0u8; 48];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| v.as_str().unwrap().parse().unwrap())
}

/// The roster lists the draw reads, by day and root.
#[derive(Default)]
struct Lists(BTreeMap<(u32, B32), Vec<RosterEntry>>);

impl RosterStore for Lists {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        Ok(self.0.get(&(day, *root)).map(|l| l.len() as u32))
    }

    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&(day, *root)).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Input("no such entry"))
    }
}

/// A case's world: the rules, the schedule and the clock.
struct World {
    sched: Schedule,
    clock: FixedClock,
}

fn world(rules: Rules) -> World {
    let t0 = N0 * DAY_MS;
    let clock = FixedClock {
        genesis_ms: t0,
        slot_ms: u64::from(rules.slot_ms),
        slots_per_epoch: u64::from(rules.slots_per_epoch),
        values: Values::from(&rules),
    };
    let sched = Schedule::new_l(vec![Entry::new(1, rules.params(), 0, t0)], rules.network_id);
    World { sched, clock }
}

/// A stand-in list of `keys` entries in keyId order, for a case whose
/// vectors give the roster's size but not its entries.
fn stand_in(keys: u32) -> Vec<RosterEntry> {
    (0..keys)
        .map(|i| {
            let mut key_id = [0u8; 32];
            key_id[28..].copy_from_slice(&(i + 1).to_be_bytes());
            RosterEntry { key_id, pubkey: [0; 48], account: key_id, weight: 100, first: true, active: true }
        })
        .collect()
}

/// The ffgLog's roster list for day N0, the `log` case's.
fn log_roster(v: &Value) -> (Roster, Vec<RosterEntry>) {
    let r = &v["8"]["ffgLog"]["rosters"][N0.to_string()];
    let rec = &r["record"];
    let record = Roster {
        roster_root: b32(&rec["rosterRoot"]),
        top: b32(&rec["top"]),
        keys: n(&rec["keys"]) as u32,
        accounts: n(&rec["accounts"]) as u32,
        w: n(&rec["W"]),
        x: n(&rec["X"]),
        f: n(&rec["F"]),
        flags: n(&rec["flags"]) as u8,
    };
    let entries = r["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| RosterEntry {
            key_id: b32(&e["keyId"]),
            pubkey: b48(&e["pubkey"]),
            account: b32(&e["account"]),
            weight: n(&e["weight"]),
            first: e["first"].as_bool().unwrap_or(true),
            active: e["active"].as_bool().unwrap_or(true),
        })
        .collect();
    (record, entries)
}

/// The state an epoch's draw reads: the Randao state as the vectors name
/// the mix's record, and the day's Roster record.
fn state_for(epoch: &Value, record: &Roster, day: u32) -> chain_state::State {
    let mix = b32(&epoch["seedMix"]);
    let st = match epoch["seedMixRecord"].as_str().unwrap() {
        "RandaoState.genesisMix" => RandaoState { mix: [0; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: mix },
        // The running mix: no block has reached epoch e - 2.
        "RandaoState" => RandaoState { mix, last_epoch: 0, oldest_epoch: 0, genesis_mix: [0; 32] },
        other => panic!("a seedMixRecord this replay doesn't build: {other}"),
    };
    let mut s = chain_state::State::new();
    typed::put(&mut s, &chain_state::keys::randao_state(), &st).unwrap();
    typed::put(&mut s, &chain_state::keys::roster(day), record).unwrap();
    with_checkpoints(&mut s, n(&epoch["epoch"]));
    s
}

/// A Finality record, which the key reads for the source a vote carries.
fn with_checkpoints(s: &mut chain_state::State, _epoch: u64) {
    use chain_exec::consensus::ffg::{ChainCheckpoint, Finality};
    let fin = Finality { curr_justified: ChainCheckpoint { epoch: 0, root: [0; 32] }, ..Finality::default() };
    typed::put(s, &chain_state::keys::finality(), &fin).unwrap();
}

/// Replays one case's epochs: the key, the own keys' seats as committees,
/// and the proposers when `proposers` is given.
fn replay(v: &Value, name: &str, rules: Rules, record: Roster, entries: Vec<RosterEntry>, proposers: bool) -> usize {
    let w = world(rules);
    let case = &v["8"]["committees"][name];
    assert_eq!(record.roster_root, b32(&case["rosterRoot"]), "{name}: the roster");
    assert_eq!(entries.len() as u64, n(&case["keys"]), "{name}: the roster's size");
    let day = N0 as u32;
    let index: BTreeMap<B32, u32> = entries.iter().enumerate().map(|(i, e)| (e.key_id, i as u32)).collect();
    let own: Vec<B32> = entries.iter().map(|e| e.key_id).collect();
    let mut lists = Lists::default();
    lists.0.insert((day, record.roster_root), entries.clone());
    let mut slots = 0;
    for e in case["epochs"].as_array().unwrap() {
        let epoch = n(&e["epoch"]);
        let s = state_for(e, &record, day);
        // The head at the epoch before's last slot: its view gives epoch e.
        let head_slot = w.clock.first_slot(epoch).saturating_sub(1);
        let key = key_on(&s, &w.sched, &w.clock, epoch).map(|k| (k.seed, k.roster_root));
        assert_eq!(key, Some((b32(&e["seedMix"]), record.roster_root)), "{name} epoch {epoch}: the key");
        let committed = chain_exec::consensus::slot::Committed::new(&s, &lists);
        let plan = plan_on(&s, &committed, &w.sched, &w.clock, head_slot, [9; 32], epoch, &own)
            .unwrap_or_else(|e| panic!("{name} epoch {epoch}: no plan: {e}"));
        let k = n(&e["committeesPerSlot"]) as usize;
        for want in e["slots"].as_array().unwrap() {
            let slot = n(&want["slot"]);
            let mut got = vec![Vec::new(); k];
            let mut seats: Vec<_> = plan.own_seats.iter().filter(|s| s.slot == slot).collect();
            seats.sort_by_key(|s| (s.committee, s.position));
            for seat in seats {
                let c = &mut got[seat.committee as usize];
                assert_eq!(seat.position as usize, c.len(), "{name} slot {slot}: positions in order");
                c.push(index[&seat.key_id]);
            }
            let want: Vec<Vec<u32>> = want["committees"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_array().unwrap().iter().map(|x| n(x) as u32).collect())
                .collect();
            assert_eq!(got, want, "{name} slot {slot}: the committees");
            for seat in plan.own_seats.iter().filter(|s| s.slot == slot) {
                assert_eq!(seat.size as usize, want[seat.committee as usize].len(), "{name} slot {slot}: size");
            }
            slots += 1;
        }
        if proposers {
            let first = w.clock.first_slot(epoch);
            for p in case["proposers"].as_array().unwrap() {
                let slot = n(&p["slot"]);
                if w.clock.epoch(slot) != epoch {
                    continue;
                }
                let got = plan.proposers[(slot - first) as usize];
                assert_eq!(got, b32(&p["keyId"]), "{name} slot {slot}: the proposer");
                assert_eq!(index[&got], n(&p["index"]) as u32, "{name} slot {slot}: its index");
            }
        }
    }
    slots
}

fn nid(v: &Value) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

/// Rule version 1's committee bounds on the vectors' network.
fn v1_rules(v: &Value) -> Rules {
    Rules::with_later_ops(nid(v))
}

/// The section's log rules.
fn log_rules(v: &Value) -> Rules {
    let r = &v["8"]["logRules"];
    let mut rules = Rules::with_later_ops(nid(v));
    rules.slot_ms = n(&r["slotMs"]) as u32;
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]) as u16;
    rules.committee_cap = n(&r["committeeCap"]) as u16;
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]) as u16;
    rules.max_roster_keys = n(&r["maxRosterKeys"]) as u16;
    rules.roster_fix_ms = n(&r["rosterFixMs"]) as u32;
    rules
}

fn stand_in_record(v: &Value, name: &str) -> (Roster, Vec<RosterEntry>) {
    let case = &v["8"]["committees"][name];
    let keys = n(&case["keys"]) as u32;
    let w = n(&case["W"]);
    let record =
        Roster { roster_root: b32(&case["rosterRoot"]), top: [0; 32], keys, accounts: keys, w, x: w, f: 0, flags: 0 };
    (record, stand_in(keys))
}

#[test]
fn the_log_case_committees_and_proposers() {
    let v = vectors();
    let (record, entries) = log_roster(&v);
    let slots = replay(&v, "log", log_rules(&v), record, entries, true);
    assert!(slots >= 4, "{slots} slots");
}

#[test]
fn the_launch_case_committees_the_running_mix_among_them() {
    let v = vectors();
    let (record, entries) = stand_in_record(&v, "launch");
    let epochs: Vec<u64> =
        v["8"]["committees"]["launch"]["epochs"].as_array().unwrap().iter().map(|e| n(&e["epoch"])).collect();
    assert!(epochs.contains(&5), "the running mix's epoch");
    replay(&v, "launch", v1_rules(&v), record, entries, false);
}

#[test]
fn the_few_keys_case_committees_empty_ones_among_them() {
    let v = vectors();
    let (record, entries) = stand_in_record(&v, "fewKeys");
    replay(&v, "fewKeys", v1_rules(&v), record, entries, false);
}

#[test]
fn the_key_reads_the_mix_of_two_epochs_before() {
    // seedMix(e) is RandaoMix[e - 2] once blocks have reached e - 2: with
    // each epoch's record distinct, the key for epoch 4 is RandaoMix[2]'s,
    // and neither its neighbour's.
    let v = vectors();
    let (record, _) = stand_in_record(&v, "launch");
    let w = world(v1_rules(&v));
    let day = N0 as u32;
    let mut s = chain_state::State::new();
    let st = RandaoState { mix: [7; 32], last_epoch: 3, oldest_epoch: 0, genesis_mix: [1; 32] };
    typed::put(&mut s, &chain_state::keys::randao_state(), &st).unwrap();
    for e in 0..=3u64 {
        typed::put(&mut s, &chain_state::keys::randao_mix(e), &typed::RandaoMix { mix: [10 + e as u8; 32] }).unwrap();
    }
    typed::put(&mut s, &chain_state::keys::roster(day), &record).unwrap();
    for e in [1, 4, 6] {
        with_checkpoints(&mut s, e);
    }
    let key = |e| key_on(&s, &w.sched, &w.clock, e).map(|k| (k.seed, k.roster_root));
    assert_eq!(key(4), Some(([12; 32], record.roster_root)));
    assert_eq!(key(1), Some(([1; 32], record.roster_root)), "the genesis mix");
    // Past the last mix kept, the running one.
    assert_eq!(key(6), Some(([7; 32], record.roster_root)));
}

// The draw inputs: each case's roster with its weights,
// each proposer's epoch and seedMix, the gap log's epoch-5 mix and the
// cross-fork forks' mixes. Until chain-tx's copy carries them each replay
// skips, saying so; at the cut (CHAIN_CUT_GATE=1) a missing field fails.

/// A draw input chain-tx's copy doesn't carry yet.
fn absent(what: &str) {
    let msg = format!("chain-tx's spec vectors lack {what} (the reference's draw inputs)");
    if std::env::var("CHAIN_CUT_GATE").as_deref() == Ok("1") {
        panic!("{msg}");
    }
    eprintln!("skipped: {msg}");
}

/// A state whose seedMix(epoch) is `mix`: the genesis mix for epochs 0 and
/// 1, else RandaoMix[epoch - 2], with the day's Roster record and Finality.
fn mix_state(epoch: u64, mix: B32, record: &Roster) -> chain_state::State {
    let mut s = chain_state::State::new();
    let st = match epoch {
        0 | 1 => RandaoState { mix: [0; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: mix },
        e => {
            typed::put(&mut s, &chain_state::keys::randao_mix(e - 2), &typed::RandaoMix { mix }).unwrap();
            RandaoState { mix: [0; 32], last_epoch: e - 2, oldest_epoch: 0, genesis_mix: [0; 32] }
        }
    };
    typed::put(&mut s, &chain_state::keys::randao_state(), &st).unwrap();
    typed::put(&mut s, &chain_state::keys::roster(N0 as u32), record).unwrap();
    with_checkpoints(&mut s, epoch);
    s
}

#[test]
fn draw_inputs_proposers_of_every_case() {
    let v = vectors();
    for name in ["log", "launch", "fewKeys"] {
        let case = &v["8"]["committees"][name];
        let Some(roster) = case.get("roster").and_then(|r| r.as_array()) else {
            absent(&format!("8.committees.{name}.roster"));
            return;
        };
        let entries: Vec<RosterEntry> = roster
            .iter()
            .map(|e| {
                let key_id = b32(&e["keyId"]);
                RosterEntry {
                    key_id,
                    pubkey: [0; 48],
                    account: key_id,
                    weight: n(&e["weight"]),
                    first: true,
                    active: true,
                }
            })
            .collect();
        let (mut record, _) = stand_in_record(&v, name);
        assert_eq!(entries.iter().map(|e| e.weight).sum::<u64>(), record.w, "{name}: W");
        record.keys = entries.len() as u32;
        let rules = if name == "log" { log_rules(&v) } else { v1_rules(&v) };
        let w = world(rules);
        let mut lists = Lists::default();
        lists.0.insert((N0 as u32, record.roster_root), entries.clone());
        let mut count = 0;
        for p in case["proposers"].as_array().unwrap() {
            let (slot, epoch) = (n(&p["slot"]), n(&p["epoch"]));
            let s = mix_state(epoch, b32(&p["seedMix"]), &record);
            let committed = chain_exec::consensus::slot::Committed::new(&s, &lists);
            let head = w.clock.first_slot(epoch).saturating_sub(1);
            let plan = plan_on(&s, &committed, &w.sched, &w.clock, head, [9; 32], epoch, &[])
                .unwrap_or_else(|e| panic!("{name} slot {slot}: no plan: {e}"));
            let got = plan.proposers[(slot - w.clock.first_slot(epoch)) as usize];
            assert_eq!(got, b32(&p["keyId"]), "{name} slot {slot}: the proposer");
            let index = entries.iter().position(|e| e.key_id == got).unwrap() as u64;
            assert_eq!(index, n(&p["index"]), "{name} slot {slot}: its index");
            count += 1;
        }
        assert!(count > 0, "{name}: proposers");
    }
}

#[test]
fn draw_inputs_gap_log_epoch5_seed_mix() {
    let v = vectors();
    let g = &v["8"]["gapLog"]["epoch5SeedMix"];
    let (Some(epoch), Some(mix)) = (g.get("epoch"), g.get("seedMix")) else {
        absent("8.gapLog.epoch5SeedMix.epoch and seedMix");
        return;
    };
    let (epoch, mix) = (n(epoch), b32(mix));
    assert_eq!(epoch, 5);
    let (record, _) = stand_in_record(&v, "log");
    let w = world(log_rules(&v));
    let s = mix_state(epoch, mix, &record);
    assert_eq!(key_on(&s, &w.sched, &w.clock, epoch).map(|k| k.seed), Some(mix), "the key reads RandaoMix[3]");
}

#[test]
fn draw_inputs_cross_fork_same_roster_seeds() {
    let v = vectors();
    let c = &v["8"]["crossFork"]["sameRoster"];
    let (Some(epoch), Some(mixes)) = (c.get("epoch"), c.get("seedMixes")) else {
        absent("8.crossFork.sameRoster.epoch and seedMixes");
        return;
    };
    let epoch = n(epoch);
    let (record, _) = stand_in_record(&v, "launch");
    let w = world(v1_rules(&v));
    for fork in ["A", "B"] {
        let mix = b32(&mixes[fork]);
        assert_eq!(c["seedMixRecords"][fork].as_str(), Some(format!("RandaoMix[{}]", epoch - 2).as_str()));
        let s = mix_state(epoch, mix, &record);
        let key = key_on(&s, &w.sched, &w.clock, epoch).unwrap_or_else(|| panic!("fork {fork}: no key"));
        assert_eq!(key.seed, mix, "fork {fork}: the key's mix");
        let seed = chain_exec::consensus::committees::seed(&nid(&v), epoch, &key.seed);
        assert_eq!(seed, b32(&c["seeds"][fork]), "fork {fork}: its seed");
    }
}

#[test]
fn the_keys_source_is_the_states_justified_checkpoint() {
    // After a real justification the state's currJustified is a later
    // epoch's checkpoint, not genesis's zero: the key carries it as it is.
    use chain_exec::consensus::ffg::{ChainCheckpoint, Finality};
    let v = vectors();
    let (record, _) = stand_in_record(&v, "launch");
    let w = world(v1_rules(&v));
    let mut s = mix_state(4, [12; 32], &record);
    let justified = ChainCheckpoint { epoch: 3, root: [8; 32] };
    let fin = Finality {
        curr_justified: justified,
        prev_justified: ChainCheckpoint { epoch: 2, root: [6; 32] },
        ..Finality::default()
    };
    typed::put(&mut s, &chain_state::keys::finality(), &fin).unwrap();
    assert_eq!(key_on(&s, &w.sched, &w.clock, 4).map(|k| k.source), Some(justified));
}
