//! A roster fix's world, as chain-exec's cost bench builds it at 8.1's
//! candidate bound (examples/cost_bench/roster.rs), at any size and with
//! the cases a fix meets mixed in: candidates whose lease ended, passed
//! over and marked in LapseBits; candidates of weight 0, left out; and
//! excluded candidates, passed over by the admission. The admitted address
//! accounts list NAMED and DROPPED keys and have a TDH leaf each. Each
//! candidate's entry and AccountKeys are made from those records, as 8.1's
//! hooks keep them (`entries::refresh`).
#![allow(dead_code)]

use chain_exec::consensus::{cap, entries, invariant, roster, Cx8, NoBls, RosterEntry, RosterLists};
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, BlsKey, CandidateAt, Incident, KeyAuth, KeyAuthAt, LapseSweep, Meta, Roster, RosterScan, ValidatorAuth,
};
use chain_exec::{ExecError, Params};
use chain_state::state::{Diff, StateView};
use chain_state::{keys, Overlay, State};
use chain_tx::consensus::validator_key_id;
use chain_tx::hash::{keccak256, B32};
use chain_tx::schedule::{Entry, Schedule};

/// 8.1's bound as the bench takes it: candidates, and the lightest of
/// them admitted.
pub const BOUND_CANDIDATES: u32 = 308_484;
pub const BOUND_ADMITTED: u32 = 13_796;
pub const NAMED: u8 = 16;
pub const LISTED: u8 = 48;

/// Candidate `i`'s address account: its wallet's word.
pub fn account(i: u32) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&keccak256(format!("chain-block fix world wallet {i}").as_bytes())[..20]);
    a
}

/// Key `j` of candidate `i`: a pubkey of its own, its keyId the pubkey's
/// (8.1's invariant).
fn pubkey(i: u32, j: u8) -> [u8; 48] {
    let mut p = [0u8; 48];
    p[..32].copy_from_slice(&keccak256(format!("chain-block fix world key {i} {j}").as_bytes()));
    p
}

fn key_id(i: u32, j: u8) -> B32 {
    validator_key_id(&pubkey(i, j))
}

/// Rule version 1 alone from slot 0 at time 0, the bench's clock.
pub fn schedule(params: &Params) -> Schedule {
    Schedule::new(vec![Entry::new(1, params.rules.params(), 0, 0)], params.network_id)
}

/// The day before's roster list, held beside the state.
pub struct Before(pub Vec<RosterEntry>);

impl RosterLists for Before {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(i as usize).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// The fix's world: the state, the day before's list, TDH day D - 1's
/// lists, the rule values, the fix's day and slot.
pub struct World {
    pub s: State,
    pub before: Before,
    pub tdh: HeldLists,
    pub params: Params,
    pub day: u32,
    pub slot: u64,
    pub candidates: u32,
    pub admitted: u32,
}

/// A world of `candidates`, the last `admitted` of them admitted. With
/// `mixed`, every 7th of the others has its lease ended and every 11th has
/// weight 0, and the rest are excluded by their Incident, as the bench's
/// all are; without, it is the bench's world.
pub fn build(candidates: u32, admitted: u32, mixed: bool) -> World {
    let params = Params::v1();
    let rules = params.rules.clone();
    let sched = schedule(&params);
    // The fix of day D at its first epoch from rosterFixMs into D - 1.
    let day = 20_800u32;
    let t = u64::from(day - 1) * chain_tx::rules::DAY_MS + u64::from(rules.roster_fix_ms);
    let slot = sched.slot_at_ms(t).expect("a slot");
    let now = sched.slot_start_ms(slot).expect("its start");
    let mut s = State::new();
    let mut before = Vec::with_capacity(admitted as usize);
    for i in 0..candidates {
        let a = account(i);
        typed::put(&mut s, &keys::candidate_at(i), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
        let heavy = i < candidates - admitted;
        let ended = mixed && heavy && i % 7 == 3;
        let weightless = mixed && heavy && i % 11 == 5;
        let seen = if ended { now - rules.lease_ms - 1 } else { now - 3_600_000 };
        let va = ValidatorAuth {
            auth_version: 1,
            auth_day: day - 2,
            wallet: a[12..].try_into().unwrap(),
            keys: if heavy { 1 } else { NAMED },
            listed: if heavy { 1 } else { LISTED },
            candidate_at: i + 1,
            weight: if weightless {
                0
            } else if heavy {
                2_000_000 + u64::from(i)
            } else {
                1_000_000
            },
            weight_day: day - 2,
            authorized_ms: seen,
            last_vote_ms: seen,
            ..ValidatorAuth::default()
        };
        typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
        let excluded = if heavy { day + 30 } else { 0 };
        let inc = Incident { excluded_until_day: excluded, last_incident_day: day - 3, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&a), &inc).unwrap();
        // A heavy account one NAMED key; an admitted one 16 NAMED, then 32
        // DROPPED, the first NAMED with the whole share.
        for j in 0..if heavy { 1 } else { LISTED } {
            let kid = key_id(i, j);
            typed::put(&mut s, &keys::key_auth_at(&a, j), &KeyAuthAt { key_id: kid }).unwrap();
            let ka = KeyAuth {
                account: a,
                pubkey: BlsKey(pubkey(i, j)),
                share: if j == 0 { 10_000 } else { 0 },
                status: if j < NAMED { KeyAuth::NAMED } else { KeyAuth::DROPPED },
                changed_day: day - 2,
                index: j,
            };
            typed::put(&mut s, &keys::key_auth(&kid), &ka).unwrap();
        }
        if heavy {
            continue;
        }
        before.push(RosterEntry {
            key_id: key_id(i, 0),
            pubkey: pubkey(i, 0),
            account: a,
            weight: 1_000_000,
            first: false,
            active: true,
        });
    }
    // 8.1's hooks' stand-in for the records written above.
    let all: Vec<B32> = (0..candidates).map(account).collect();
    entries::refresh(&mut s, &all).unwrap();
    before.sort_by_key(|e| e.key_id);
    let mut leaves: Vec<TdhLeaf> = before
        .iter()
        .map(|e| {
            let wallet: [u8; 20] = e.account[12..].try_into().unwrap();
            TdhLeaf { wallet, cid: keccak256(&wallet), identity_tdh: 1_000_000, wallet_tdh: 1_000_000, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut tdh = HeldLists::new();
    let d = tdh.insert_lists(day - 1, Lists { leaves, ..Lists::default() }).unwrap();
    typed::put(&mut s, &keys::tdh_day(day - 1), &d.tdh_day()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: day - 1 }).unwrap();
    let w: u64 = before.iter().map(|e| e.weight).sum();
    let prev = Roster { keys: admitted, accounts: admitted, w, x: w, ..Roster::default() };
    typed::put(&mut s, &keys::roster(day - 1), &prev).unwrap();
    let sc = RosterScan { candidates, oldest_roster: day - 1, ..RosterScan::default() };
    typed::put(&mut s, &keys::roster_scan(), &sc).unwrap();
    // A lapse pass under way, its marks all reached: the fix reads every
    // chunk to rewrite them.
    typed::put(&mut s, &keys::lapse_sweep(), &LapseSweep { lease_at_ms: now - 1, next: 0 }).unwrap();
    invariant::check(&s).expect("8.1's invariant on the world's state");
    World { s, before: Before(before), tdh, params, day, slot, candidates, admitted }
}

/// The fix of the world's day on an overlay of `base`: what it fixed and
/// every record it wrote.
pub fn fix(w: &World, base: &dyn StateView) -> (roster::Fixed, Diff) {
    let sched = schedule(&w.params);
    let cx = Cx8 {
        slot: w.slot,
        parent_slot: w.slot - 1,
        parent_root: [0; 32],
        sched: &sched,
        names: &EveryHolder,
        bls: &NoBls,
        rosters: &w.before,
    };
    let at = roster::FixAt::alone(&sched, w.day, w.slot).unwrap();
    let mut o = Overlay::new(base);
    let f = roster::fix(&mut o, &cx, &w.tdh, at, &cap::groups_v1()).expect("the fix runs");
    (f, o.into_diff())
}
