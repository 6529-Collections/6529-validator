//! 8.1's guards on the fix by entries (CHAIN-SPEC 8.1 and 8.9 in
//! draft A), vector `fixEntries`: the reference's 16 seeded write
//! sequences replayed draw for draw from Python's `random.Random` (each
//! step a step of the chain run through its own function), 8.1's
//! invariant after every step, every slot processing's fixes held to the
//! fix by records (`slot::Later::RECORDS`), and each sequence's counts,
//! last roster root and registration root the vector's.

mod common;
#[path = "common/py_random.rs"]
mod py_random;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeMap;

use chain_exec::consensus::slot::{self, Committed, Later, SlotRan};
use chain_exec::consensus::{faults, invariant, roster, votes};
use chain_exec::tdh::TdhLeaf;
use chain_exec::typed::{self, CandidateAt, KeyAuth, MergeWork, Roster, RosterScan, ValidatorAuth};
use chain_state::keys;
use chain_tx::hash::{address_word, keccak256, unhex32, B32, ZERO32};
use chain_tx::schedule::{Entry, Schedule};
use py_random::PyRandom;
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

/// An account's wallet label, its test keys and shares, and its weight.
type Genesis = (&'static str, &'static [(usize, u16)], u64);

/// The genesis accounts (the reference's GENESIS) and fixEntries' others,
/// each with its test keys (ENTRY_EXTRA).
const GENESIS: [Genesis; 7] = [
    ("g1", &[(0, 1), (1, 1), (2, 2)], 1_000),
    ("g2", &[(3, 1), (4, 1)], 200),
    ("g3", &[(5, 1), (6, 3)], 150),
    ("g4", &[(7, 1)], 150),
    ("g5", &[(8, 1), (9, 1)], 100),
    ("g6", &[(10, 1)], 100),
    ("g7", &[(11, 1)], 100),
];
const EXTRA: [(&str, &[usize]); 6] =
    [("r0", &[12]), ("r1", &[13]), ("r2", &[14, 15]), ("r3", &[16]), ("r4", &[17, 18]), ("p4", &[19])];
/// ENTRY_STEPS: each kind and its weight.
const STEPS: [(&str, usize); 9] = [
    ("auth", 24),
    ("vote", 18),
    ("scan", 8),
    ("tdh", 6),
    ("exclude", 7),
    ("bar", 3),
    ("bind", 10),
    ("ends", 4),
    ("advance", 22),
];

/// `_entry_leaves`: a TDH day's leaves, each wallet in a cluster of its own
/// or one of three shared ones, whose identityTDH is up to twice its
/// wallets' sum.
fn entry_leaves(rng: &mut PyRandom, labels: &[String]) -> Vec<TdhLeaf> {
    let kinds = ["own", "c1", "c2", "c3"];
    let of: Vec<&str> = labels.iter().map(|_| rng.choice(&kinds)).collect();
    let mut leaves: Vec<TdhLeaf> = Vec::new();
    for (i, lab) in labels.iter().enumerate() {
        let a = wallet(lab);
        let c = of[i];
        let members = if c == "own" { 1 } else { of.iter().filter(|x| **x == c).count() };
        let cid = if c == "own" {
            keccak256(&[b"cid".as_slice(), &a].concat())
        } else {
            keccak256(&[b"cid".as_slice(), c.as_bytes()].concat())
        };
        let tdh = rng.choice(&[0u64, 40, 90, 150, 300, 1_000]);
        leaves.push(TdhLeaf { wallet: a, cid, identity_tdh: 0, wallet_tdh: tdh, wallet_count: members as u8 });
    }
    for c in ["c1", "c2", "c3"] {
        let idx: Vec<usize> = (0..labels.len()).filter(|i| of[*i] == c).collect();
        let s: u64 = idx.iter().map(|i| leaves[*i].wallet_tdh).sum();
        for i in idx {
            leaves[i].identity_tdh = s + s * rng.randint(0, 4) / 4;
        }
    }
    for (i, l) in leaves.iter_mut().enumerate() {
        if of[i] == "own" {
            l.identity_tdh = l.wallet_tdh;
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    leaves
}

/// One of fixEntries' sequences as it ran: its counts and roots.
#[derive(Debug, PartialEq, Eq)]
struct Ran {
    steps: BTreeMap<String, u64>,
    fixes: u64,
    candidates: u32,
    last_day: u32,
    roster_root: B32,
    registration_root: B32,
}

struct Seq {
    w: World,
    rng: PyRandom,
    /// The block's day's TDH day; the binding step is done with it.
    tdh_day: u32,
    fixes: u64,
    version: BTreeMap<String, u64>,
}

impl Seq {
    fn ctx_rules(&self, slot: u64) -> chain_tx::rules::Rules {
        self.w.sched.rules_at(slot).unwrap().clone()
    }

    /// Slot processing to `nxt` after the head, the fixes held to the fix
    /// by records on a copy, both trees and every list the same.
    fn slot_processing(&mut self, nxt: u64) -> SlotRan {
        let w = &mut self.w;
        let (sched, base) = (w.sched.clone(), w.rosters.clone());
        let parent = w.s.copy_full();
        let store = common::OneFork::new(&base, &parent);
        let committed = Committed::new(&parent, &store);
        let cx = ctx(nxt, w.head, &sched, &committed, &chain_exec::settle::EveryHolder);
        let mut oracle = w.s.copy_full();
        let ran = slot::run_with(&mut w.s, &cx, &committed, &w.held, &w.seats, &[], Later::FAST, w.height + 1).unwrap();
        let old =
            slot::run_with(&mut oracle, &cx, &committed, &w.held, &w.seats, &[], Later::RECORDS, w.height + 1).unwrap();
        let rows =
            |r: &SlotRan| r.fixes.iter().map(|f| (f.day, f.record.clone(), f.entries.clone())).collect::<Vec<_>>();
        assert_eq!(rows(&ran), rows(&old), "the fix by entries differs from the fix by records");
        assert_eq!(w.s.roots(), oracle.roots(), "the fix by entries leaves another state than the fix by records");
        for f in &ran.fixes {
            w.rosters.0.insert(f.day, f.entries.clone());
        }
        self.fixes += ran.fixes.len() as u64;
        ran
    }

    fn binding_of(&self, lab: &str) -> Option<B32> {
        chain_exec::bindings::binding_of(&self.w.s, &wallet(lab)).unwrap().map(|b| b.principal_id)
    }

    fn auth_of(&self, a: &B32) -> Option<ValidatorAuth> {
        let k = keys::validator_auth(a);
        chain_state::records::exists(&self.w.s, &k).unwrap().then(|| typed::get(&self.w.s, &k).unwrap())
    }

    fn key_auth(&self, t: usize) -> Option<KeyAuth> {
        let k = keys::key_auth(&self.w.keys[t].key_id);
        chain_state::records::exists(&self.w.s, &k).unwrap().then(|| typed::get(&self.w.s, &k).unwrap())
    }

    /// An authorization by `signer` for `principal` (ZERO32 for its own
    /// account) naming `ks`, each share drawn, at the next version of
    /// `vk`: whether it applied.
    fn authorize(&mut self, slot: u64, signer: &str, ks: &[usize], principal: B32, vk: &str) -> bool {
        let keys: Vec<(usize, u16)> = ks.iter().map(|k| (*k, self.rng.randint(1, 5) as u16)).collect();
        let next = self.version.get(vk).copied().unwrap_or(1) + 1;
        let it = self.w.auth(signer, &keys, principal, next);
        match self.w.apply_auth(slot, &it) {
            Ok(_) => {
                self.version.insert(vk.into(), next);
                true
            }
            Err(_) => false,
        }
    }

    fn incident(&mut self, slot: u64, a: &B32, safety: bool, ladder_first: u16) {
        let mut rules = self.ctx_rules(slot);
        rules.fault_exclusion_from = 1;
        rules.incident_ladder.first = ladder_first;
        let day = self.w.day(slot);
        faults::open_incident(&mut self.w.s, &rules, day, a, day, safety).unwrap();
    }

    fn raise_last_vote(&mut self, a: &B32, t: u64) {
        votes::raise_last_vote(&mut self.w.s, a, t, false, &mut Default::default()).unwrap();
    }

    fn merge_to_step_3(&mut self, slot: u64) {
        let (now, height) = (self.w.lease_at(slot), self.w.height);
        let rules = self.ctx_rules(slot);
        let room = chain_exec::prices::Prices::of(&rules).binding().min_room();
        loop {
            let k = keys::merge_work();
            let stage = chain_state::records::exists(&self.w.s, &k)
                .unwrap()
                .then(|| typed::get::<MergeWork, _>(&self.w.s, &k).unwrap().stage);
            if stage.is_none_or(|s| s > 3) {
                break;
            }
            chain_exec::bindings::merge::step(
                &mut self.w.s,
                1_000_000_000,
                1_000_000_000,
                room,
                now,
                height,
                rules.handle_cooldown_ms,
                &mut vec![],
                &chain_tx::ids::asset_fake6529(),
                false,
            )
            .unwrap();
        }
    }
}

/// `entry_sequence(n)`: from the genesis roster, `steps` steps drawn by
/// ENTRY_STEPS' weights, each run at the current slot, the rule values
/// (maxRosterKeys, minVoteWeight) changing at a drawn slot.
fn entry_sequence(v: &Json, n: u32, steps: u32) -> Ran {
    let mut rng = PyRandom::new(6_529_000 + n);
    let base = log_rules(b32(&v["1"]["network"]["validator2"]["networkId"]));
    let genesis: Vec<GenesisAt<'_>> = GENESIS.iter().map(|(l, k, x)| (*l, k.to_vec(), *x)).collect();
    let mut w = anchor_world(&base, test_keys(), &genesis);
    let mut pools: BTreeMap<String, Vec<usize>> =
        GENESIS.iter().map(|(l, k, _)| (l.to_string(), k.iter().map(|x| x.0).collect())).collect();
    pools.extend(EXTRA.iter().map(|(l, k)| (l.to_string(), k.to_vec())));
    let labels: Vec<String> = pools.keys().cloned().collect();
    let leaves = entry_leaves(&mut rng, &labels);
    w.tdh_leaves(N0, leaves);
    // maxRosterKeys never falls (3.2), from the genesis roster's 12 keys.
    let limit = rng.randint(12, 20) as u16;
    let mvw = rng.choice(&[0u64, 30, 50]);
    let change = rng.randint(4, 60);
    let later_keys = rng.randint(u64::from(limit), 24) as u16;
    let later_mvw = rng.choice(&[0, mvw, 80]);
    let ladder_first = rng.randint(1, 4) as u16;
    // The reference patches the values from `change` on; a schedule entry
    // activates at an epoch start, the first at or after it. Only a fix
    // reads them, at an epoch's first slot (the gap tests' `patched`).
    let with = |k: u16, m: u64| chain_tx::rules::Rules { max_roster_keys: k, min_vote_weight: m, ..base.clone() };
    let per = u64::from(base.slots_per_epoch);
    let at = change.div_ceil(per) * per;
    w.sched = std::rc::Rc::new(Schedule::new_l(
        vec![
            Entry::new(1, with(limit, mvw).params(), 0, T0),
            Entry::new(1, with(later_keys, later_mvw).params(), at, T0 + at * u64::from(base.slot_ms)),
        ],
        base.network_id,
    ));
    let mut q = Seq { w, rng, tdh_day: N0, fixes: 0, version: BTreeMap::new() };
    let (mut p, mut r): (Option<B32>, Option<B32>) = (None, None);
    let (mut merging, mut merges) = (false, 0u32);
    let mut slot = 1u64;
    let mut did: BTreeMap<String, u64> = BTreeMap::new();
    let kinds: Vec<&str> = STEPS.iter().flat_map(|(k, x)| std::iter::repeat_n(*k, *x)).collect();
    let r4 = wallet("r4");
    for i in 0..steps {
        let mut kind = q.rng.choice(&kinds);
        match kind {
            "auth" => {
                let lab = q.rng.choice(&labels.iter().map(String::as_str).collect::<Vec<_>>()).to_string();
                let pool = pools[&lab].clone();
                let k = q.rng.randint(0, pool.len() as u64) as usize;
                let ks = q.rng.sample(&pool, k);
                let principal = match q.binding_of(&lab) {
                    Some(id) if lab == "r4" || lab == "p4" => id,
                    _ => ZERO32,
                };
                let vk = if principal != ZERO32 { format!("{principal:?}") } else { lab.clone() };
                if !q.authorize(slot, &lab, &ks, principal, &vk) {
                    kind = "refused";
                }
            }
            "vote" => {
                let n = typed::get::<RosterScan, _>(&q.w.s, &keys::roster_scan()).unwrap().candidates;
                let listed: Vec<B32> = (0..n)
                    .map(|j| typed::get::<CandidateAt, _>(&q.w.s, &keys::candidate_at(j)).unwrap().account)
                    .collect();
                let t = q.w.lease_at(slot);
                for a in listed {
                    let va = q.auth_of(&a).unwrap();
                    if q.rng.random() < 0.67 && t > va.last_vote_ms {
                        q.raise_last_vote(&a, t);
                    }
                }
            }
            "scan" => {
                let budget = q.rng.choice(&[4_000u64, 20_000, 1_000_000_000]);
                let rules = q.ctx_rules(slot);
                let held = q.w.held.clone();
                roster::scan_step(&mut q.w.s, &held, &chain_exec::prices::Prices::of(&rules), budget).unwrap();
            }
            "tdh" => {
                let day = q.tdh_day + 1;
                if day <= q.w.day(slot) {
                    let leaves = entry_leaves(&mut q.rng, &labels);
                    q.w.tdh_leaves(day, leaves);
                    q.tdh_day = day;
                }
            }
            "exclude" => {
                let lab = q.rng.choice(&labels.iter().map(String::as_str).collect::<Vec<_>>()).to_string();
                let a = account(&lab);
                let safety = q.rng.random() < 0.2;
                q.incident(slot, &a, safety, ladder_first);
            }
            "bar" => {
                let mut named = Vec::new();
                for lab in &labels {
                    for t in &pools[lab] {
                        if q.key_auth(*t).is_some_and(|k| k.status == KeyAuth::NAMED) {
                            named.push(q.w.keys[*t].key_id);
                        }
                    }
                }
                if !named.is_empty() {
                    let kid = q.rng.choice(&named);
                    let day = q.w.day(slot);
                    let lists = q.w.rosters.clone();
                    let sched = q.w.sched.clone();
                    let cx = ctx(slot, q.w.head, &sched, &lists, &chain_exec::settle::EveryHolder);
                    faults::bar(&mut q.w.s, &cx, &kid, day).unwrap();
                    let keys_of = q.w.keys.clone();
                    for pool in pools.values_mut() {
                        pool.retain(|t| keys_of[*t].key_id != kid);
                    }
                }
            }
            "bind" => {
                if merging {
                    kind = "refused";
                } else if p.is_none() {
                    let id = q.w.principal(&format!("entries P{n}"), &[wallet("p4")], 1, ZERO32);
                    p = Some(id);
                    if !p_auth(&mut q, slot, id, &[19]) {
                        kind = "refused";
                    }
                } else if q.binding_of("r4").is_none() {
                    let pid = p.unwrap();
                    if q.rng.random() < 0.5 {
                        q.incident(slot, &address_word(&r4), false, ladder_first);
                    }
                    let (cycle, height) = (q.tdh_day, q.w.height);
                    chain_exec::bindings::bind(
                        &mut q.w.s,
                        &pid,
                        &r4,
                        2,
                        keccak256(b"cid r4"),
                        cycle,
                        height,
                        &chain_tx::ids::asset_fake6529(),
                    )
                    .unwrap();
                } else if !pools["r4"].iter().any(|t| q.key_auth(*t).is_some_and(|k| Some(k.account) == p)) {
                    let pid = p.unwrap();
                    if q.rng.random() < 0.4 {
                        let (now, held) = (q.w.lease_at(slot), q.w.held.clone());
                        chain_exec::bindings::unbind(&mut q.w.s, &pid, &r4, now, &held).unwrap();
                    } else {
                        let a = address_word(&r4);
                        let t = q.w.lease_at(slot);
                        if let Some(va) = q.auth_of(&a) {
                            if va.keys != 0 && t > va.last_vote_ms {
                                q.raise_last_vote(&a, t);
                            }
                        }
                        let ks: Vec<usize> = pools["p4"].iter().chain(&pools["r4"]).copied().collect();
                        if !p_auth(&mut q, slot, pid, &ks) {
                            kind = "refused";
                        }
                    }
                } else {
                    let pid = p.unwrap();
                    let (now, held) = (q.w.lease_at(slot), q.w.held.clone());
                    chain_exec::bindings::unbind(&mut q.w.s, &pid, &r4, now, &held).unwrap();
                }
            }
            "ends" => {
                let pva = p.and_then(|id| q.auth_of(&id));
                if merging {
                    q.merge_to_step_3(slot);
                    p = r;
                    merging = false;
                } else if pva.is_some_and(|va| va.keys != 0) {
                    merges += 1;
                    let rid =
                        q.w.principal(&format!("entries R{n}.{merges}"), &[wallet(&format!("m{merges}"))], 1, ZERO32);
                    r = Some(rid);
                    let block = chain_exec::params::Block { height: q.w.height, time_ms: q.w.lease_at(slot) };
                    let day = q.w.day(slot);
                    chain_exec::bindings::rule::start_merge(
                        &mut q.w.s,
                        &rid,
                        &p.unwrap(),
                        day,
                        block,
                        &chain_tx::ids::asset_fake6529(),
                    )
                    .unwrap();
                    merging = true;
                } else {
                    kind = "refused";
                }
            }
            _ => {
                let gap = 4 * q.rng.randint(2, 10);
                let nxt = slot + q.rng.choice(&[1, 2, 3, gap]);
                q.slot_processing(nxt);
                q.w.head = (nxt, root(&format!("entries {n} {i}")));
                q.w.height += 1;
                slot = nxt;
            }
        }
        invariant::check(&q.w.s).unwrap_or_else(|e| panic!("sequence {n}, step {i} ({kind}): {e:?}"));
        *did.entry(kind.to_string()).or_insert(0) += 1;
    }
    q.slot_processing(slot + 4);
    invariant::check(&q.w.s).unwrap();
    let last_day = *q.w.rosters.0.keys().next_back().unwrap();
    let rec = typed::get::<Roster, _>(&q.w.s, &keys::roster(last_day)).unwrap();
    Ran {
        steps: did,
        fixes: q.fixes,
        candidates: typed::get::<RosterScan, _>(&q.w.s, &keys::roster_scan()).unwrap().candidates,
        last_day,
        roster_root: rec.roster_root,
        registration_root: q.w.s.roots().1,
    }
}

/// An authorization of identity `p` by r4's or p4's wallet, whichever is
/// bound to it, naming `ks`: whether it applied.
fn p_auth(q: &mut Seq, slot: u64, p: B32, ks: &[usize]) -> bool {
    let Some(signer) = ["r4", "p4"].into_iter().find(|l| q.binding_of(l) == Some(p)) else { return false };
    q.authorize(slot, signer, ks, p, &format!("{p:?}"))
}

#[test]
fn the_fix_entries_sequences() {
    let v = vectors();
    let x = &v["8"]["fixEntries"];
    let seqs = x["sequences"].as_array().unwrap();
    assert_eq!(seqs.len(), 16);
    let mut fixes = 0;
    for (k, want) in seqs.iter().enumerate() {
        let got = entry_sequence(&v, k as u32, 40);
        let steps: BTreeMap<String, u64> =
            want["steps"].as_object().unwrap().iter().map(|(s, c)| (s.clone(), n(c))).collect();
        let w = Ran {
            steps,
            fixes: n(&want["fixes"]),
            candidates: n(&want["candidates"]) as u32,
            last_day: n(&want["lastDay"]) as u32,
            roster_root: b32(&want["rosterRoot"]),
            registration_root: b32(&want["registrationRoot"]),
        };
        assert_eq!(got, w, "sequence {k}, seed {}", want["seed"]);
        fixes += got.fixes;
    }
    assert_eq!(fixes, n(&x["fixes"]));
}
