//! CHAIN-SPEC 8.9's `unrealized` vectors: 8.8's read of a block's pulled-up
//! pair, what 8.4's epoch processing step 1 would make `currJustified` and
//! `finalized` if the block's epoch ended at its post-state. Fork choice
//! takes the pair as an input; the shell computes it with chain-exec's
//! `consensus::ffg::unrealized`, which these cases run.
//!
//! The cases run on the logs' clock: four 6-hour slots a day, two an
//! epoch, from T0, the start of day N0 = 20,769. One schedule has the logs'
//! values throughout; the other adds an entry at day N0 + 2 (slot 8) with
//! `finalityNum` 3 and `finalityDen` 4.

mod forkchoice_common;

use chain_exec::consensus::ffg::{self, Finality};
use chain_exec::consensus::{Cx8, NoBls, NoRosters};
use chain_exec::settle::EveryHolder;
use chain_exec::typed::{self, Checkpoint, Roster};
use chain_node::sm::forkchoice::ChainCheckpoint;
use chain_state::keys;
use chain_state::state::State;
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use forkchoice_common::{b32, chain_spec, cpv, n};
use serde_json::Value;

const N0: u64 = 20_769;
const DAY_MS: u64 = 86_400_000;

/// The logs' rules (8.9): 6-hour slots, two an epoch, committees of 3 up
/// to 4 a slot, 24 roster keys, the fix at 12:00. The network ID plays no
/// part in epoch processing. Nor does `systemWorkBps`, which the vectors
/// leave at rule version 1's 10%: on four blocks a day that fails 3.2's
/// worst-day rule once 8.1's lapse sweep counts, so the schedule takes
/// 15%, as chain-block's test chain does.
fn log_rules(v: &Value) -> Rules {
    let r = &v["8"]["logRules"];
    let mut rules = Rules::v1([0; 32]);
    rules.slot_ms = n(&r["slotMs"]).try_into().unwrap();
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]).try_into().unwrap();
    rules.committee_cap = n(&r["committeeCap"]).try_into().unwrap();
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]).try_into().unwrap();
    rules.max_roster_keys = n(&r["maxRosterKeys"]).try_into().unwrap();
    rules.roster_fix_ms = n(&r["rosterFixMs"]).try_into().unwrap();
    rules.system_work_bps = 1_500;
    rules
}

fn schedule(v: &Value, which: &str) -> Schedule {
    let rules = log_rules(v);
    let t0 = N0 * DAY_MS;
    let mut entries = vec![Entry::new(1, rules.params(), 0, t0)];
    if which != "one entry" {
        assert_eq!(which, "finalityNum 3 and finalityDen 4 from day N0 + 2");
        let later = Rules { finality_num: 3, finality_den: 4, ..rules.clone() };
        let day_slots = DAY_MS / u64::from(rules.slot_ms);
        entries.push(Entry::new(1, later.params(), 2 * day_slots, t0 + 2 * DAY_MS));
    }
    let s = Schedule::new(entries, rules.network_id);
    assert_eq!(s.check(), Vec::<String>::new(), "{which}");
    s
}

fn finality(f: &Value) -> Finality {
    Finality {
        bits: n(&f["bits"]).try_into().unwrap(),
        prev_justified: cpv(&f["prevJustified"]),
        curr_justified: cpv(&f["currJustified"]),
        finalized: cpv(&f["finalized"]),
        prev_target_weight: n(&f["prevTargetWeight"]),
        curr_target_weight: n(&f["currTargetWeight"]),
        oldest_epoch: n(&f["oldestEpoch"]),
    }
}

#[test]
fn chain_spec_unrealized_vectors() {
    let v = chain_spec();
    let cases = v["8"]["unrealized"].as_array().expect("unrealized");
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let sched = schedule(&v, c["schedule"].as_str().unwrap());
        let slot = n(&c["slot"]);
        assert_eq!(sched.epoch(slot), Some(n(&c["epoch"])), "{name}");
        let mut s = State::new();
        typed::put(&mut s, &keys::finality(), &finality(&c["finality"])).unwrap();
        for cp in c["checkpoints"].as_array().unwrap() {
            typed::put(&mut s, &keys::checkpoint(n(&cp["epoch"])), &Checkpoint { root: b32(&cp["root"]) }).unwrap();
        }
        for r in c["rosters"].as_array().unwrap() {
            let day: u32 = n(&r["day"]).try_into().unwrap();
            let rec = Roster {
                roster_root: [0; 32],
                top: [0; 32],
                keys: 12,
                accounts: 7,
                w: n(&r["W"]),
                x: n(&r["X"]),
                f: n(&r["F"]),
                flags: 0,
            };
            typed::put(&mut s, &keys::roster(day), &rec).unwrap();
        }
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched: &sched,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let (j, f) = ffg::unrealized(&s, &cx, &b32(&c["blockRoot"])).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let want: (ChainCheckpoint, ChainCheckpoint) = (cpv(&c["unrealizedJustified"]), cpv(&c["unrealizedFinalized"]));
        assert_eq!((j, f), want, "{name}");
    }
}
