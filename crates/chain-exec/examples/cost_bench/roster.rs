//! The roster fix at 8.1's bound (CHAIN-SPEC 8.1),
//! for the first block after a gap, which runs one fix a day of the gap.
//! Four cases, each on an overlay of the same full state:
//!
//! - `roster: fix by entries at the bound`: `roster::fix`, the fix a node
//!   runs. 308,484 candidates, each a CandidateAt entry, its lease running
//!   and its last vote in the window; the 294,688 heaviest excluded by
//!   their entry's `excludedUntilDay`, so the admission passes over them;
//!   each with one NAMED key; the 13,796 lightest admitted, address
//!   accounts whose AccountKeys hold
//!   16 NAMED keys, one of them with the whole share, so each keeps its
//!   one seat; each one's wallet a leaf of TDH day D - 1, read for its
//!   party; the day before's roster of the same 13,796 accounts; and a
//!   lapse pass under way, so the fix reads the 10 LapseBits records. The
//!   cap runs over 13,796 parties under rule version 1's groups.
//! - `roster: fix by records at the bound`: `roster::fix_by_records`, the
//!   guards' oracle, on the same state: each candidate's CandidateAt,
//!   ValidatorAuth, Principal and AddressBinding (both absent) and the
//!   Incident the admission reaches; each admitted account's 48-entry key
//!   list, 16 NAMED and 32 DROPPED, KeyAuthAt and KeyAuth each.
//! - `roster: later gap fix from memory`: the fix by entries through
//!   `roster::fix_with`, its reads held from a first fix (`roster::Reads`),
//!   as a gap block's later fixes run (`slot::Later::MEMORY`).
//! - `roster: exact shortcut`: the next day's fix by `roster::fix_settled`
//!   over the fix's list.
//!
//! Each case's priced RU is its work at rule version 1's rows
//! (`chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::V1)`), which the fix's own work counter
//! must equal: the fix by entries 1,559,236,300 (8.1's bound, the group
//! table's 17 listed leaves among it).

use std::time::Instant;

use chain_exec::consensus::{cap, entries, roster, Cx8, NoBls, RosterEntry, RosterLists};
use chain_exec::prices::Prices;
use chain_exec::settle::EveryHolder;
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, AccountKeys, BlsKey, CandidateAt, Incident, KeyAuth, KeyAuthAt, LapseSweep, Meta, Roster, RosterScan,
    ValidatorAuth,
};
use chain_exec::{ExecError, Params};
use chain_state::{keys, Overlay, State};
use chain_tx::consensus::validator_key_id;
use chain_tx::hash::{keccak256, B32};
use serde_json::{json, Value as Json};

use crate::harness::{ms, time, Stats};

pub const CANDIDATES: u32 = 308_484;
pub const ADMITTED: u32 = 13_796;
pub const NAMED: u8 = 16;
pub const LISTED: u8 = 48;
/// 8.1's bound at rule version 1 (vector `fixWork`'s `ruleVersion1`).
pub const BOUND_RU: u64 = 1_559_236_300;
/// Section 6's median, ns an RU.
pub const NS_PER_RU: f64 = 2.1;

pub struct RosterResult {
    pub name: String,
    pub stats: Stats,
    /// The fix's own work counter, where it has one.
    pub work: Option<u64>,
    /// The case's work at rule version 1's rows, the RU it is priced at.
    pub priced: Option<u64>,
    /// Each timed part's median, ns.
    pub parts: Vec<(String, Stats)>,
}

impl RosterResult {
    pub fn json(&self) -> Json {
        let ru = |s: &Stats| s.median() as f64 / NS_PER_RU;
        json!({
            "name": self.name,
            "time": self.stats.json(),
            "ruAt2.1ns": ru(&self.stats),
            "fixWork": self.work,
            "pricedRu": self.priced,
            "nsPerPricedRu": self.priced.map(|p| self.stats.median() as f64 / p as f64),
            "parts": self.parts.iter().map(|(n, s)| json!({"name": n, "time": s.json(), "ruAt2.1ns": ru(s)})).collect::<Vec<_>>(),
        })
    }

    pub fn print(&self) {
        println!(
            "roster: {:<44} | {:>9.2} ms (worst {:>9.2}) | {:>7.1}M RU at 2.1 ns{}{}",
            self.name,
            ms(self.stats.median()),
            ms(self.stats.worst()),
            self.stats.median() as f64 / NS_PER_RU / 1e6,
            self.priced.map_or(String::new(), |p| format!(
                " | priced {:.1}M, {:.3} ns a priced RU",
                p as f64 / 1e6,
                self.stats.median() as f64 / p as f64
            )),
            self.work.map_or(String::new(), |w| format!(" | fix work {:.1}M", w as f64 / 1e6)),
        );
        for (n, s) in &self.parts {
            println!(
                "roster:   {:<42} | {:>9.2} ms (worst {:>9.2}) | {:>7.1}M RU at 2.1 ns",
                n,
                ms(s.median()),
                ms(s.worst()),
                s.median() as f64 / NS_PER_RU / 1e6
            );
        }
    }
}

/// Candidate `i`'s address account: its wallet's word.
fn account(i: u32) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&keccak256(format!("cost_bench roster wallet {i}").as_bytes())[..20]);
    a
}

/// Key `j` of candidate `i`: a pubkey of its own, and its keyId the
/// pubkey's (8.1's invariant).
fn pubkey(i: u32, j: u8) -> [u8; 48] {
    let mut p = [0u8; 48];
    p[..32].copy_from_slice(&keccak256(format!("cost_bench roster key {i} {j}").as_bytes()));
    p
}

fn key_id(i: u32, j: u8) -> B32 {
    validator_key_id(&pubkey(i, j))
}

/// The day before's roster list, held beside the state.
struct Before(Vec<RosterEntry>);

impl RosterLists for Before {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(i as usize).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// The fix's world: the state, the day before's list, the rule values,
/// the fix's day and slot.
struct World {
    s: State,
    before: Before,
    /// TDH day D - 1's lists: each admitted account's wallet a leaf of
    /// its own, read for its party (8.1 step 3).
    tdh: HeldLists,
    params: Params,
    day: u32,
    slot: u64,
}

/// Admitted candidates come last: `i` from CANDIDATES - ADMITTED.
fn admitted(i: u32) -> bool {
    i >= CANDIDATES - ADMITTED
}

fn build() -> World {
    let params = Params::v1();
    let rules = &params.rules;
    assert_eq!(rules.max_candidates(), u64::from(CANDIDATES), "the bound is maxCandidates");
    let sched = params.lone_schedule();
    // The fix of day D at its first epoch from rosterFixMs into D - 1.
    let day = 20_800u32;
    let t = u64::from(day - 1) * chain_tx::rules::DAY_MS + u64::from(rules.roster_fix_ms);
    let slot = sched.slot_at_ms(t).expect("a slot");
    let now = sched.slot_start_ms(slot).expect("its start");
    let mut s = State::new();
    let mut before = Vec::with_capacity(ADMITTED as usize);
    for i in 0..CANDIDATES {
        let a = account(i);
        typed::put(&mut s, &keys::candidate_at(i), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
        let heavy = !admitted(i);
        let va = ValidatorAuth {
            auth_version: 1,
            auth_day: day - 2,
            wallet: a[12..].try_into().unwrap(),
            keys: if heavy { 1 } else { NAMED },
            listed: if heavy { 1 } else { LISTED },
            candidate_at: i + 1,
            weight: if heavy { 2_000_000 + u64::from(i) } else { 1_000_000 },
            weight_day: day - 2,
            authorized_ms: now - 3_600_000,
            last_vote_ms: now - 3_600_000,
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
            let named = j < NAMED;
            let ka = KeyAuth {
                account: a,
                pubkey: BlsKey(pubkey(i, j)),
                share: if j == 0 { 10_000 } else { 0 },
                status: if named { KeyAuth::NAMED } else { KeyAuth::DROPPED },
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
    // 8.1's hooks' stand-in for the records written above: each entry and
    // AccountKeys from its inputs.
    let all: Vec<B32> = (0..CANDIDATES).map(account).collect();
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
    let prev = Roster { keys: ADMITTED, accounts: ADMITTED, w, x: w, ..Roster::default() };
    typed::put(&mut s, &keys::roster(day - 1), &prev).unwrap();
    let sc = RosterScan { candidates: CANDIDATES, oldest_roster: day - 1, ..RosterScan::default() };
    typed::put(&mut s, &keys::roster_scan(), &sc).unwrap();
    // A lapse pass under way, its marks all reached: the fix reads every
    // chunk to rewrite them.
    typed::put(&mut s, &keys::lapse_sweep(), &LapseSweep { lease_at_ms: now - 1, next: 0 }).unwrap();
    chain_exec::consensus::invariant::check(&s).expect("8.1's invariant on the bench's state");
    World { s, before: Before(before), tdh, params, day, slot }
}

/// The bench's Cx8 at the fix's slot over the day before's list.
fn cx_of<'a>(w: &'a World, sched: &'a chain_tx::schedule::Schedule) -> Cx8<'a> {
    Cx8 {
        slot: w.slot,
        parent_slot: w.slot - 1,
        parent_root: [0; 32],
        sched,
        names: &EveryHolder,
        bls: &NoBls,
        rosters: &w.before,
    }
}

/// The fix by entries' work at rule version 1's rows: the day before's
/// entries, each candidate's entry, each admitted account's AccountKeys,
/// NAMED keys and leaf, and the 10 LapseBits records.
fn entries_priced(w: &World) -> u64 {
    let (p, f) =
        (Prices::table(chain_tx::rules::RuleSetKind::V1), Prices::table(chain_tx::rules::RuleSetKind::V1).fix());
    let chunks = u64::from(chain_exec::consensus::lapse::chunks(&w.params.rules));
    let (n, a) = (u64::from(CANDIDATES), u64::from(ADMITTED));
    f.previous() * a
        + f.candidate() * n
        + a * (f.account() + f.key() * u64::from(NAMED) + f.party())
        + p.fix_chunk() * chunks
}

/// The fix by records' work at rule version 1's rows: the day before's
/// entries, each candidate's records and the Incident the admission
/// reaches, each admitted account's whole list and leaf, the chunks.
fn records_priced(w: &World) -> u64 {
    let (p, r) =
        (Prices::table(chain_tx::rules::RuleSetKind::V1), Prices::table(chain_tx::rules::RuleSetKind::V1).records());
    let chunks = u64::from(chain_exec::consensus::lapse::chunks(&w.params.rules));
    let (n, a) = (u64::from(CANDIDATES), u64::from(ADMITTED));
    let dropped = u64::from(LISTED - NAMED);
    p.fix().previous() * a
        + (r.candidate() + r.incident()) * n
        + a * (r.key() * u64::from(NAMED) + r.dropped() * dropped + p.fix().party())
        + p.fix_chunk() * chunks
}

/// Case 1: `roster::fix`, the fix by entries, on an overlay of the full
/// state.
fn by_entries(w: &World, reps: usize) -> (RosterResult, roster::Fixed) {
    let sched = w.params.lone_schedule();
    let groups = cap::groups_v1();
    let cx = cx_of(w, &sched);
    let at = roster::FixAt::alone(&sched, w.day, w.slot).unwrap();
    let (stats, f) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        roster::fix(&mut o, &cx, &w.tdh, at, &groups).expect("the fix runs")
    });
    assert_eq!(f.entries.len() as u32, ADMITTED, "one entry an admitted account");
    assert_eq!(f.record.x, f.record.w, "every admitted account active and carried");
    let priced = entries_priced(w);
    assert_eq!((f.work, priced), (BOUND_RU, BOUND_RU), "the fix's work at 8.1's bound");
    // Its reads alone, through the same overlay, to place the time: each
    // candidate's entry, and each admitted account's AccountKeys.
    let (cands, n) = time(reps, || {
        let o = Overlay::new(&w.s);
        let mut n = 0u64;
        for i in 0..CANDIDATES {
            n += typed::get::<CandidateAt, _>(&o, &keys::candidate_at(i)).unwrap().weight;
        }
        n
    });
    let (lists, m) = time(reps, || {
        let o = Overlay::new(&w.s);
        let mut m = 0u64;
        for i in CANDIDATES - ADMITTED..CANDIDATES {
            m += typed::get::<AccountKeys, _>(&o, &keys::account_keys(&account(i))).unwrap().keys.len() as u64;
        }
        m
    });
    assert!(n > 0 && m > 0);
    let parts = vec![
        (format!("its reads: {CANDIDATES} CandidateAt entries"), cands),
        (format!("its reads: {ADMITTED} AccountKeys of {NAMED} keys"), lists),
    ];
    (
        RosterResult {
            name: "fix by entries at the bound".into(),
            stats,
            work: Some(f.work),
            priced: Some(priced),
            parts,
        },
        f,
    )
}

/// Case 2: `roster::fix_by_records`, the oracle, on the same state.
fn by_records(w: &World, reps: usize, want: &roster::Fixed) -> RosterResult {
    let sched = w.params.lone_schedule();
    let groups = cap::groups_v1();
    let cx = cx_of(w, &sched);
    let at = roster::FixAt::alone(&sched, w.day, w.slot).unwrap();
    let (stats, f) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        roster::fix_by_records(&mut o, &cx, &w.tdh, at, &groups).expect("the fix runs")
    });
    assert_eq!((&f.record, &f.entries), (&want.record, &want.entries), "the oracle's fix is the fix by entries'");
    let priced = records_priced(w);
    assert_eq!(f.work, priced, "the oracle's work at its rows");
    RosterResult {
        name: "fix by records at the bound".into(),
        stats,
        work: Some(f.work),
        priced: Some(priced),
        parts: vec![],
    }
}

/// Case 3: `roster::fix_with` with the reads a first fix left, as a gap
/// block's later fixes run (`slot::Later::MEMORY`), each run on a fresh
/// overlay.
fn memory(w: &World, reps: usize, want: &roster::Fixed) -> RosterResult {
    let sched = w.params.lone_schedule();
    let cx = cx_of(w, &sched);
    let groups = cap::groups_v1();
    let at = roster::FixAt::alone(&sched, w.day, w.slot).unwrap();
    let mut reads = roster::Reads::default();
    roster::fix_with(&mut Overlay::new(&w.s), &cx, &w.tdh, at, &groups, &mut reads).unwrap();
    let (stats, got) = time(reps, || {
        let mut o = Overlay::new(&w.s);
        roster::fix_with(&mut o, &cx, &w.tdh, at, &groups, &mut reads).expect("the fix runs")
    });
    assert_eq!(&got, want, "the fix from memory is the full fix, its work too");
    let priced = entries_priced(w);
    RosterResult {
        name: "later gap fix from memory".into(),
        stats,
        work: Some(got.work),
        priced: Some(priced),
        parts: vec![],
    }
}

/// Case 4: the next day's fix by the exact shortcut over the fix `prev`,
/// on an overlay holding its record.
fn shortcut(w: &World, reps: usize, prev: &roster::Fixed) -> RosterResult {
    let sched = w.params.lone_schedule();
    let t = sched.slot_start_ms(w.slot).unwrap() + chain_tx::rules::DAY_MS;
    let slot = sched.slot_at_ms(t).unwrap();
    let cx = Cx8 { slot, parent_slot: w.slot - 1, ..cx_of(w, &sched) };
    let mut base = Overlay::new(&w.s);
    typed::put(&mut base, &keys::roster(w.day), &prev.record).unwrap();
    let (stats, got) = time(reps, || {
        let mut o = Overlay::new(&base);
        roster::fix_settled(&mut o, &cx, w.day + 1, slot, prev).expect("the shortcut runs")
    });
    assert!(got.settled && got.entries.len() == prev.entries.len());
    assert_eq!(got.record.w, prev.record.w, "the same entries, their weights with them");
    // Gate 2's two lists, day D's and the day before's, gate 4's
    // candidates' entries, and each account's ValidatorAuth.
    let a = u64::from(ADMITTED);
    let priced = Prices::table(chain_tx::rules::RuleSetKind::V1).settled_work(2 * a, u64::from(CANDIDATES), a);
    assert_eq!(got.work, priced, "the shortcut's work at its rows");
    RosterResult { name: "exact shortcut".into(), stats, work: Some(got.work), priced: Some(priced), parts: vec![] }
}

/// The read primitives on the fix's own state, as prims.rs takes them on
/// the 1M-record world: 1,000 present keys spread over the candidates'
/// entries, read from state and through an overlay as the fix reads, and
/// 1,000 absent principals; then each family the two fixes read. Each
/// Stats is of 1,000 reads.
fn reads(w: &World, reps: usize) -> RosterResult {
    let present: Vec<Vec<u8>> = (0..1_000u32).map(|i| keys::candidate_at((i * 7_919) % CANDIDATES)).collect();
    let absent: Vec<Vec<u8>> = (0..1_000u32)
        .map(|i| keys::principal(&keccak256(format!("cost_bench roster absent {i}").as_bytes())))
        .collect();
    use chain_state::state::StateView;
    use std::hint::black_box;
    let (st, _) = time(reps, || {
        for k in &present {
            black_box(w.s.get(k).unwrap());
        }
    });
    let (ov, _) = time(reps, || {
        let o = Overlay::new(&w.s);
        for k in &present {
            black_box(o.get(k).unwrap());
        }
    });
    let (ab, _) = time(reps, || {
        for k in &absent {
            black_box(w.s.get(k).unwrap());
        }
    });
    let mut parts = vec![
        ("1,000 reads of a present record".to_string(), st),
        ("1,000 reads of a present record, through an overlay".to_string(), ov),
        ("1,000 reads of an absent record".to_string(), ab),
    ];
    let spread = |i: u32| (i * 7_919) % CANDIDATES;
    let listed = |i: u32| CANDIDATES - ADMITTED + (i * 7_919) % ADMITTED;
    let fams: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("CandidateAt", (0..1_000).map(|i| keys::candidate_at(spread(i))).collect()),
        ("AccountKeys", (0..1_000).map(|i| keys::account_keys(&account(listed(i)))).collect()),
        ("ValidatorAuth", (0..1_000).map(|i| keys::validator_auth(&account(spread(i)))).collect()),
        ("Incident", (0..1_000).map(|i| keys::incident(&account(spread(i)))).collect()),
        ("KeyAuthAt", (0..1_000).map(|i| keys::key_auth_at(&account(listed(i)), (i % 48) as u8)).collect()),
        ("KeyAuth", (0..1_000).map(|i| keys::key_auth(&key_id(listed(i), (i % 48) as u8))).collect()),
        ("Principal, absent", (0..1_000).map(|i| keys::principal(&account(spread(i)))).collect()),
        (
            "AddressBinding, absent",
            (0..1_000).map(|i| keys::address_binding(&account(spread(i))[12..].try_into().unwrap())).collect(),
        ),
        ("LapseBits, absent", (0..1_000).map(|i| keys::lapse_bits(i % 10)).collect()),
    ];
    for (name, ks) in &fams {
        let size = w.s.get(&ks[0]).unwrap().map_or(0, |v| v.len());
        let (t, _) = time(reps, || {
            let o = Overlay::new(&w.s);
            for k in ks {
                black_box(o.get(k).unwrap());
            }
        });
        parts.push((format!("1,000 reads of {name}, {size} B, through an overlay"), t));
    }
    let total = Stats { ns: vec![0], peak_bytes: 0 };
    RosterResult { name: "state reads on the fix's state".into(), stats: total, work: None, priced: None, parts }
}

/// The fix's state: its record counts and the proof depth of about 1,000
/// sampled keys, spread over the candidates' entries.
fn state_info(w: &World) -> Json {
    let mut depths = Vec::new();
    for i in (0..CANDIDATES).step_by((CANDIDATES / 997) as usize).take(997) {
        if let Ok(pf) = w.s.prove(&keys::candidate_at(i)) {
            depths.push(u64::from(pf.depth));
        }
    }
    let n = depths.len().max(1) as f64;
    let (a, b) = w.s.len();
    json!({
        "records": [a, b],
        "sampled": depths.len(),
        "depthMean": depths.iter().sum::<u64>() as f64 / n,
        "depthMax": depths.iter().copied().max().unwrap_or(0),
    })
}

pub fn run_all(reps: usize) -> (Vec<RosterResult>, Json) {
    let t = Instant::now();
    let w = build();
    let info = state_info(&w);
    eprintln!("cost_bench: the roster world, {info}, built in {:.1} s", t.elapsed().as_secs_f64());
    let r = reads(&w, reps);
    let (one, fixed) = by_entries(&w, reps);
    let two = by_records(&w, reps, &fixed);
    let three = memory(&w, reps, &fixed);
    let four = shortcut(&w, reps, &fixed);
    (vec![r, one, two, three, four], info)
}
