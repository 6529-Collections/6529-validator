//! The range walk under `vestRule` 2 as the $6529 chain runs it, every
//! amount vesting linearly (P61 7.4 and 7.5, as at
//! draft A, D181; rules ledger-conservation-linear and
//! ledger-v3-unvested-link, whose rows pin draft B), run
//! through chain-exec's own executor, block by block. The cases are the
//! Lean lane's `vectors/p61/walkl_linear.json`, read in place from the
//! repository's `vectors/p61`, which CI runs through
//! `Validator.Ledger.LinearWalk`. Its SHA-256 is pinned here
//! (`WALKL_LINEAR`), and its format is `vectors/p61/README.md`'s "The walk
//! under `vestRule` 2 in steady state".
//!
//! The file holds two block logs of the reference's own harness at
//! draft A (scripts/walkl_linear.py), each from the chain's first block:
//! - `steady/log`: 538 blocks and 134 walks, with 879 units of the
//!   settle's walk and 94 of the best-effort walk. Nine key buckets fold
//!   into their accounts' own buckets, the last into one that holds
//!   entries. Seven accounts go to the off-roster list, and C's step 2
//!   incident forfeits its bucket.
//! - `steady/d30`: `vestDivisor` 30, step 2 or 3 incidents inside runs of
//!   days with no award, and a fold that forfeits as its block's last
//!   unit: op 852, in the block of slot 208, whose budget is 1.
//!
//! **How it runs.** Each block runs chain-exec's own block steps, in the
//! composition the section 7 harness uses (`tests/spec_awards.rs`'s
//! `Chain::try_run`), from the block's own inputs, which its `endBlock`
//! carries:
//! 1. the Incident writes the file gives before the block
//!    (`awards::write_incident`);
//! 2. slot processing for each slot since the parent's:
//!    `consensus::slot::day_start`, the switch step and
//!    `awards::slot_weight`;
//! 3. system work, `system::deletion_then_settle` under the block's
//!    budget. chain-exec decides when a walk starts and which days it
//!    takes (`settle::ready` and `range_end`, by `daily::may_start`),
//!    starts it (`settle::start`) and runs its chunks (`settle::chunks`,
//!    with `settle_bucket`, `fold_bucket` and the finish), reading the
//!    authorization map as its `Names`;
//! 4. the best-effort walk (`off_roster::Walk`) in the room the settle
//!    left;
//! 5. the Incident writes of the block's transactions;
//! 6. the block's end, `awards::block_end`, with its proposer and votes,
//!    which writes the weights and KeyDays and enrols the buckets;
//! 7. its AUTH section's changes, into the map the next block reads;
//! 8. the node's after-block check, `consensus::invariant::check_with`:
//!    8.1's invariant and `settle::linear_invariant`.
//!
//! Those steps are chain-exec's own functions, and the test reimplements
//! none of them. It builds the starting state, the Asset record and
//! `pre`'s principals; it feeds each block its inputs; and it reads what
//! chain-exec reports and writes. What does not run is the rest of a
//! node's block: the block frame, `system::run_with`'s other steps,
//! `slot::advance`'s epoch and roster work, and `end_of_block`'s fee and
//! RANDAO parts.
//!
//! **What must hold.**
//! - Each block's day is its slot's on chain-exec's schedule for the logs'
//!   clock (`schedule`: rule version 3 from N0 + 2 with the case's
//!   `vestDivisor`).
//! - The file's ops are what chain-exec ran, and nothing else ran:
//!   - each `walkStart` is the start chain-exec made in that block, each
//!     day's issuance, slots, vote total and keys, each key with its
//!     bucket's holder (`awards::holder`) and weights;
//!   - each `walkUnit` is the unit at its place in `Chunks::ran`, its
//!     account and key, its naming the map's;
//!   - `walkFinish` is where the chunks finish the walk;
//!   - each `offRosterUnit` is the best-effort walk's unit at its place;
//!   - each `enroll` is a KeyDay `block_end` wrote, naming the op's
//!     account, whose bucket of the key, the op's holder, it enrolled.
//! - Every unit's record, from `settle::Unit`, and every block's watched
//!   balances, issued total, `finishedDay`, changed VestEntries and
//!   changed ForfeitEntries are the file's, word for word. No case, block
//!   or unit is skipped. One value of a unit is the test's own: a fold's
//!   `day`, the walk's first day, since `Unit::Folded` has none. One field
//!   of an op is not compared: a `walkUnit`'s or an `offRosterUnit`'s
//!   `passed`, which chain-exec works out itself (`dest_walked`), and only
//!   for a linked fold, which neither case has.
//! - The state after every unit. Each prefix of a block's units runs again
//!   from the state before the block, under a budget equal to the
//!   prefix's own work (for the best-effort walk, a room), so chain-exec
//!   stops after exactly those units. Its units must be the full run's
//!   first ones. On that state, and at every block's end:
//!   - the balances add up to the issued total;
//!   - every bucket's UNVESTED balance equals its VestEntries' left;
//!   - ForfeitEntries' left, with the returns the walk's start fixed that
//!     no unit has taken, is at most FORFEIT_POOL.
//!
//!   chain-exec's `settle::linear_invariant` holds on every prefix state
//!   too, as on every block's end, with one stand-in. Inside an account's
//!   turn a key bucket's fold can move entries into an own bucket that has
//!   no Bucket record until the account's own unit writes it, and the
//!   invariant wants one. For that bucket alone the check lends the
//!   record a leaver writes, `cycle` the walk's first day less one: 8
//!   times in steady/log and 9 in steady/d30 (`stand_ins`).
//! - At each start, its ForfeitEntries, with the returns it fixed, are
//!   within the FORFEIT_POOL it read.
//! - At each finish every share of Q the start fixed is taken, and every
//!   KeyDay of the walk's days is paid.
//! - The counts (`TALLY`). `budget_other` holds the blocks whose budget is
//!   not chain-exec's `system_work_ru`: the 8 blocks of steady/d30's days
//!   51 and 52, at 1.
//!
//! **What the cases never reach**, each a case for later:
//! - `key_unit`'s fold into the own bucket inside a walk of several days:
//!   no dropped key's `lastDay` falls strictly inside one;
//! - `SettleCursor::begin`'s `prevDayEnd` range, which needs a late start
//!   with an account listed on the block's day: steady/d30's one late
//!   start has `prevDayEnd` equal to `dayEnd`. And `unlist` with
//!   `walkEnd` below `dayEnd`: every unlist here has equal ends;
//! - a key's first weight for a day before its block's, which brings a
//!   new account into dayEnd's range: every `enroll` is for its block's
//!   day;
//! - a linked fold or an own bucket's fold, which under `vestRule` 2
//!   chain-exec refuses, and a binding or merge;
//! - a pass or a leave of the best-effort walk, and an account listed again
//!   off the off-roster list;
//! - a payout by a route, to an address account or in CLAIM, a fee flow,
//!   and any other ledger step between the walk's units;
//! - an Incident write during a walk that covers a later day of it, which
//!   leaves a share unpaid;
//! - a fold that must forfeit by the step its account's first unit held
//!   on the walk's first day, not by the Incident's step then
//!   (`settle::chunks`' `if fold.day == n { c.step }`): no case writes an
//!   Incident between an account's first unit and its fold, so the two
//!   agree. chain-exec's own
//!   `a_fold_in_a_resumed_turn_forfeits_by_the_held_step` covers it.
//!
//! A unit, a best-effort walk's unit or an op of a kind outside these
//! stops the replay by name.
//!
//! **The mutants**, each planted alone where it lives in production, the
//! test run, and the source restored and checked by SHA-256. The first
//! two are the forfeiting fold's own:
//! - foldGuardRemoved, `settle::fold_bucket` merging whatever the forfeit
//!   (`if !moved.is_empty()` for `if f.forfeited == 0 &&
//!   !moved.is_empty()`): steady/d30 alone fails, at op 852 in the block
//!   of slot 208. A's own bucket holds 0 and gets the forfeited key
//!   bucket's entries, so the checks after that unit fail (its UNVESTED
//!   is not its entries' left, and the invariant finds entries above the
//!   balance), then the after-block invariant (VestEntries of a bucket
//!   with no Bucket record) and the block;
//! - foldPassesTrue, `fold_bucket` passing `true` to `daily::fold_entries`:
//!   every fold drops its entries. Both fail at op 67 in the block of slot
//!   18, the first fold, on the check after it;
//! - releaseDayLate, an entry's first part released two days after its
//!   day (`Linear::entry_release`): both fail at op 64 in the block of
//!   slot 18, the first unit with a release, on its record;
//! - poolIgnoresEntries, `settle::start` reading no ForfeitEntries: the
//!   records of the walk's units fail, steady/log first at op 715 in the
//!   block of slot 174 and steady/d30 at op 294 in the block of slot 66;
//! - settleSkipsLink, `settle::settle_bucket` not writing the entries its
//!   settle returns: both fail at op 33 in the block of slot 14, the first
//!   settle with an award, on the check after it;
//! - mayStartEarly, `daily::may_start` one epoch early: both fail at op 3
//!   in the block of slot 4, where chain-exec starts the walk of N0 that
//!   the file starts two slots later.

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::awards::VoteWindow;
use chain_econ::daily::{OffUnit, SettleRules};
use chain_econ::linear::{entries_left, VestEntry};
use chain_exec::awards::{self, Clock, End, Vote};
use chain_exec::consensus::{Cx8, NoBls, NoRosters};
use chain_exec::off_roster::Walk;
use chain_exec::settle::{self, SettleRun, Unit};
use chain_exec::system::OffRosterWalk;
use chain_exec::typed::{self, ForfeitEntries, KeyDay, VestEntries};
use chain_exec::{money, Block, Env, Params};
use chain_state::keys::{self, family, HolderKind};
use chain_state::state::{StateScan, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use serde_json::{json, Value};

/// The SHA-256 of the repository's `vectors/p61/walkl_linear.json` this
/// replay was checked against. When the Lean lane writes the file anew,
/// check the replay and update this and the counts.
const WALKL_LINEAR: &str = "092c180790fb3017097cdd12c9f8298191cebc879672fd5bc10f83ac352dcb35";

/// N0, the logs' first day (the reference's `GENESIS_DAY_V2`), the day of
/// slot 0 and `issuanceStartDay`.
const N0: u32 = 20_769;
/// Rule version 3, which sets `vestRule` 2, from day N0 + 2 in both runs
/// (scripts/walkl_linear.py's `A_OFF`).
const A_OFF: u64 = 2;

const ZERO: B32 = [0; 32];

/// The repository's `vectors/p61/walkl_linear.json`, its SHA-256 pinned.
fn file() -> Value {
    use sha2::{Digest, Sha256};
    let path = "vectors/p61/walkl_linear.json";
    let bytes = std::fs::read(format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    let got: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got, WALKL_LINEAR, "{path}: not the bytes this replay was checked against");
    serde_json::from_slice(&bytes).unwrap()
}

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

fn dec(v: &Value) -> u128 {
    text(v).parse().unwrap_or_else(|_| panic!("not a decimal: {v}"))
}

fn word(v: &Value) -> B32 {
    let h = text(v).strip_prefix("0x").unwrap_or_else(|| panic!("not a word: {v}"));
    assert!(h.len() == 64 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)), "not a word: {v}");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap();
    }
    out
}

/// An account the file may give as null: zero, as execution writes it.
fn account(v: &Value) -> B32 {
    if v.is_null() {
        ZERO
    } else {
        word(v)
    }
}

fn hex(w: &B32) -> String {
    format!("0x{}", w.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

fn entries_json(es: &[VestEntry]) -> Value {
    json!(es.iter().map(|e| json!([e.day, e.part.to_string(), e.left.to_string()])).collect::<Vec<_>>())
}

/// The logs' rule set: rule set L with vectors_settle's LOG_RULES, 6-hour
/// slots, two to an epoch.
fn log_rules() -> Rules {
    let mut r = Rules::with_later_ops([0; 32]);
    r.slot_ms = 21_600_000;
    r.slots_per_epoch = 2;
    r.max_roster_keys = 2_900;
    r.roster_fix_ms = 43_200_000;
    r
}

/// vectors_linear's `_log_sched(2)`: rule version 1 from N0 at slot 0,
/// rule version 2 from N0 + 1, rule version 3 from N0 + 2 setting
/// `vestRule` 2 and the case's `vestDivisor`.
fn schedule(d: u16) -> Schedule {
    let r0 = log_rules();
    let spd = chain_exec::params::DAY_MS / u64::from(r0.slot_ms);
    let t0 = u64::from(N0) * chain_exec::params::DAY_MS;
    let day = chain_exec::params::DAY_MS;
    let es = vec![
        Entry::new(1, r0.params(), 0, t0),
        Entry::new(2, vec![], spd, t0 + day),
        Entry::new(
            3,
            vec![(0x0904, d.to_be_bytes().to_vec()), (0x090C, 2u16.to_be_bytes().to_vec())],
            A_OFF * spd,
            t0 + A_OFF * day,
        ),
    ];
    let s = Schedule::new_l_logs(es, [0; 32], &[0x090C], false);
    assert_eq!(s.check(), Vec::<String>::new(), "the logs' schedule");
    s
}

/// Every record of family `id`, its key less the family's two bytes.
fn family_rows(view: &dyn StateScan, id: u16) -> Vec<(Vec<u8>, Vec<u8>)> {
    let prefix = id.to_be_bytes();
    let mut out = Vec::new();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = view.range(&prefix, after.as_deref(), 4_096).unwrap();
        let n = page.len();
        let last = page.last().map(|x| x.0.clone());
        out.extend(page.into_iter().map(|(k, v)| (k[2..].to_vec(), v)));
        match last {
            Some(k) if n == 4_096 => after = Some(k),
            _ => break,
        }
    }
    out
}

fn b32_at(k: &[u8], at: usize) -> B32 {
    k[at..at + 32].try_into().unwrap()
}

/// Every bucket's VestEntries, by its Balance holder.
fn vest_lists(view: &dyn StateScan) -> BTreeMap<B32, Vec<VestEntry>> {
    family_rows(view, family::VEST_ENTRIES)
        .into_iter()
        .map(|(k, _)| {
            let (a, kid) = (b32_at(&k, 0), b32_at(&k, 32));
            (
                awards::holder(&a, &kid),
                typed::get::<VestEntries, _>(view, &keys::vest_entries(&a, &kid)).unwrap().entries,
            )
        })
        .collect()
}

fn pool_list(view: &dyn StateScan) -> Vec<VestEntry> {
    let k = keys::forfeit_entries();
    if chain_state::records::exists(view, &k).unwrap() {
        typed::get::<ForfeitEntries, _>(view, &k).unwrap().entries
    } else {
        Vec::new()
    }
}

/// One block's inputs, from its ops.
struct Inputs {
    slot: u64,
    proposer: (B32, B32),
    votes: Vec<Vote>,
    auth: Vec<(B32, Option<B32>)>,
    /// The Incident writes before the block, and those its transactions
    /// make: `(account, from, to, step)`.
    before: Vec<(B32, u32, u32, u8)>,
    edits: Vec<(B32, u32, u32, u8)>,
}

/// What a block's system work did, and the state it left on an overlay.
struct Sys<'s> {
    o: Overlay<'s, State>,
    run: SettleRun,
    walk: Walk,
}

/// What the replay ran, by path.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tally {
    blocks: usize,
    starts: usize,
    /// The settle's walk's units: settles, folds and of those the ones
    /// that forfeited, own buckets left for the off-roster list, and units
    /// with no day to settle.
    settles: usize,
    folds: usize,
    folds_forfeiting: usize,
    left: usize,
    no_days: usize,
    /// The best-effort walk's settles, and of those its vestDust closes.
    off_settles: usize,
    off_closed: usize,
    /// The KeyDays `block_end` wrote, each one of the file's `enroll`s.
    enrolls: usize,
    /// The three checks, after every unit and at every block's end, and
    /// the prefix runs that gave the state after each unit.
    checks: usize,
    prefix_runs: usize,
    /// `settle::linear_invariant` on every prefix state, and the own
    /// Bucket records it was lent inside an account's turn.
    invariants: usize,
    stand_ins: usize,
    /// The blocks whose budget is not the rule set's system budget.
    budget_other: usize,
}

/// The counts each case must give, a function of the file.
const TALLY: [(&str, Tally); 2] = [
    (
        "steady/log",
        Tally {
            blocks: 538,
            starts: 134,
            settles: 862,
            folds: 9,
            folds_forfeiting: 0,
            left: 7,
            no_days: 1,
            off_settles: 94,
            off_closed: 7,
            enrolls: 342,
            checks: 1_511,
            prefix_runs: 973,
            invariants: 973,
            stand_ins: 8,
            budget_other: 0,
        },
    ),
    (
        "steady/d30",
        Tally {
            blocks: 538,
            starts: 134,
            settles: 862,
            folds: 9,
            folds_forfeiting: 1,
            left: 7,
            no_days: 1,
            off_settles: 34,
            off_closed: 7,
            enrolls: 344,
            checks: 1_451,
            prefix_runs: 913,
            invariants: 913,
            stand_ins: 9,
            budget_other: 8,
        },
    ),
];

struct Case {
    id: String,
    sched: Schedule,
    s: State,
    names: BTreeMap<B32, B32>,
    parent: u64,
    height: u64,
    w: u128,
    cur: B32,
    watch: Vec<(HolderKind, B32)>,
    /// What the walk under way's start fixed of `Q` for the keys it
    /// counted, less what its units took; and its first day.
    untaken: u128,
    walk_first: u32,
    prev_vest: BTreeMap<B32, Vec<VestEntry>>,
    prev_pool: Vec<VestEntry>,
    tally: Tally,
}

type Res<T> = Result<T, String>;

fn ensure(cond: bool, msg: impl FnOnce() -> String) -> Res<()> {
    if cond {
        Ok(())
    } else {
        Err(msg())
    }
}

fn ex(e: chain_exec::ExecError) -> String {
    format!("chain-exec stops the block: {e}")
}

impl Case {
    fn new(c: &Value) -> Case {
        let d = u16::try_from(num(&c["vestDivisor"])).unwrap();
        let sched = schedule(d);
        let pre = &c["pre"];
        for f in ["Balance", "SettleCursor", "Bucket", "OffRosterAccount", "Incident", "VestEntries", "ForfeitEntries"]
        {
            assert_eq!(pre[f], json!([]), "the cases start with no {f}");
        }
        let cur = sched.rules_at(0).unwrap().currency_asset;
        assert_eq!(pre["IssuedTotal"], json!([{"asset": hex(&cur), "total": "0"}]));
        let mut s = State::new();
        let asset = typed::Asset {
            kind: 1,
            decimals: 18,
            cap: chain_econ::SUPPLY_CAP,
            symbol: "$fake6529".into(),
            ..typed::Asset::default()
        };
        typed::put(&mut s, &keys::asset(&cur), &asset).unwrap();
        for p in pre["Principal"].as_array().unwrap() {
            assert!(p["mergedInto"].is_null());
            let pr = typed::Principal { kind: 1, status: 1, created_height: 1, ..typed::Principal::default() };
            typed::put(&mut s, &keys::principal(&word(&p["principal"])), &pr).unwrap();
        }
        let names =
            c["authorization"].as_array().unwrap().iter().map(|x| (word(&x["keyId"]), word(&x["account"]))).collect();
        let watch = c["watch"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (HolderKind::from_u8(num(&w["holderKind"]) as u8).unwrap(), word(&w["holder"])))
            .collect();
        Case {
            id: text(&c["id"]).to_string(),
            sched,
            s,
            names,
            parent: 0,
            height: 0,
            w: dec(&c["slotWeight"]),
            cur,
            watch,
            untaken: 0,
            walk_first: 0,
            prev_vest: BTreeMap::new(),
            prev_pool: Vec::new(),
            tally: Tally::default(),
        }
    }

    fn day_of(&self, slot: u64) -> u32 {
        u32::try_from(self.sched.cycle_day(slot).unwrap()).unwrap()
    }

    /// The block's system work on an overlay of `base`, the state before
    /// it, as chain-exec's block runs it: the Incident writes before the
    /// block, slot processing (`slot::day_start`, the switch step,
    /// `awards::slot_weight`) for each slot since the parent's, then
    /// `system::deletion_then_settle` under `budget`, and the best-effort
    /// walk in `room`, or, for `None`, in what the settle left.
    fn system<'s>(&self, base: &'s State, b: &Inputs, budget: u64, room: Option<u64>) -> Res<Sys<'s>> {
        let mut o = Overlay::new(base);
        for (a, f, t, st) in &b.before {
            awards::write_incident(&mut o, a, *f, *t, *st).map_err(ex)?;
        }
        let cx = Cx8 {
            slot: b.slot,
            parent_slot: self.parent,
            parent_root: [0; 32],
            sched: &self.sched,
            names: &self.names,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let mut last_day = (self.parent != 0).then(|| self.day_of(self.parent));
        for x in self.parent + 1..=b.slot {
            chain_exec::consensus::slot::day_start(&mut o, &cx, x, &mut last_day).map_err(ex)?;
            let sw = chain_exec::consensus::slot::switch_at(&mut o, &cx, x, self.height + 1).map_err(ex)?;
            ensure(sw.is_none(), || "a switch step: neither case has one".into())?;
            awards::slot_weight(&mut o, self.day_of(x), self.w).map_err(ex)?;
        }
        let rules = self.sched.rules_at(b.slot).unwrap();
        let params = Params::new(rules.clone());
        let block = Block { height: self.height + 1, time_ms: self.sched.slot_start_ms(b.slot).unwrap() };
        let held = chain_exec::tdh::HeldLists::new();
        let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let (deleted, run) = chain_exec::system::deletion_then_settle(&mut o, &env, &cx, budget).map_err(ex)?;
        ensure(deleted.is_none(), || "a switch's deletion: neither case has one".into())?;
        let mut walk = Walk::new();
        let room = room.unwrap_or(budget.saturating_sub(run.chunks.work));
        walk.walk(&mut o, &env, &cx, budget, room).map_err(ex)?;
        Ok(Sys { o, run, walk })
    }

    /// After a unit: the balances add up to the issued total; every
    /// bucket's UNVESTED balance is its VestEntries' left; and
    /// ForfeitEntries' left, with `untaken`, the returns the walk's start
    /// fixed that no unit has taken, is at most FORFEIT_POOL.
    fn checks(&mut self, view: &(impl StateScan + StateWrite), untaken: u128, at: &str) -> Vec<String> {
        self.tally.checks += 1;
        let mut bad = Vec::new();
        let (mut total, mut unvested) = (0u128, BTreeMap::new());
        for (k, _) in family_rows(view, family::BALANCE) {
            let (kind, h, asset) = (HolderKind::from_u8(k[0]).unwrap(), b32_at(&k, 1), b32_at(&k, 33));
            if asset != self.cur {
                continue;
            }
            let x = money::balance(view, kind, &h, &self.cur).unwrap();
            total += x;
            if kind == HolderKind::Unvested && x != 0 {
                unvested.insert(h, x);
            }
        }
        let issued = settle::issued(view, &self.cur).unwrap();
        if total != issued {
            bad.push(format!("{at}: the balances add up to {total}, {issued} issued"));
        }
        let lists = vest_lists(view);
        let holders: BTreeSet<&B32> = lists.keys().chain(unvested.keys()).collect();
        for h in holders {
            let u = unvested.get(h).copied().unwrap_or(0);
            let left = entries_left(lists.get(h).map_or(&[][..], |e| &e[..])).unwrap();
            if u != left {
                bad.push(format!("{at}: {}: UNVESTED {u}, its VestEntries' left {left}", hex(h)));
            }
        }
        let p = money::balance(view, HolderKind::System, &settle::forfeit_pool(), &self.cur).unwrap();
        let left = entries_left(&pool_list(view)).unwrap();
        if left + untaken > p {
            bad.push(format!("{at}: ForfeitEntries' left {left} and {untaken} untaken above FORFEIT_POOL {p}"));
        }
        bad
    }

    /// A walk unit as the file writes it, from chain-exec's report.
    fn walk_unit(&mut self, i: usize, ran: &settle::Ran) -> Res<Value> {
        Ok(match ran.units.as_slice() {
            [] => {
                self.tally.no_days += 1;
                json!({"opIndex": i, "result": "noDays"})
            }
            [u @ Unit::Settled { .. }] => {
                self.tally.settles += 1;
                settled_json(i, u, false)
            }
            [Unit::Folded { to, to_key, forfeited, unvested, fees, .. }] => {
                self.tally.folds += 1;
                self.tally.folds_forfeiting += usize::from(*forfeited != 0);
                json!({"opIndex": i, "result": "folded", "holder": hex(&awards::holder(to, to_key)),
                       "forfeited": forfeited.to_string(), "unvested": unvested.to_string(), "fees": fees.to_string(),
                       "day": self.walk_first})
            }
            [Unit::LeftUnsettled { .. }] => {
                self.tally.left += 1;
                json!({"opIndex": i, "result": "left"})
            }
            other => return Err(format!("op {i}: chain-exec's unit {other:?}: neither case has one")),
        })
    }

    /// One block, `ops` its ops through its `endBlock`: run as chain-exec
    /// runs it and held to the file. Returns the units it ran, as the file
    /// writes them, and its end.
    fn block(&mut self, ops: &[(usize, &Value)], faults: &mut Vec<String>) -> Res<(Vec<Value>, Value)> {
        let (ei, end) = *ops.last().unwrap();
        ensure(end["op"] == "endBlock", || format!("op {ei}: ops after the last block's end"))?;
        let slot = num(&end["slot"]);
        let id = self.id.clone();
        let at = |i: usize| format!("{id} op {i} (block of slot {slot})");
        let day = u32::try_from(num(&end["day"])).unwrap();
        ensure(slot > self.parent, || format!("{}: a block at slot {slot} after slot {}", at(ei), self.parent))?;
        ensure(self.day_of(slot) == day, || format!("{}: day {day}, not slot {slot}'s on the logs' clock", at(ei)))?;
        let budget = u64::try_from(dec(&end["budget"])).unwrap();
        let rules = self.sched.rules_at(slot).unwrap().clone();
        let lin = Params::new(rules.clone()).settle_rules_in(&self.sched).unwrap();
        self.tally.budget_other += usize::from(budget != rules.system_work_ru());
        let p = &end["proposer"];
        let votes: Vec<Vote> = end["votes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| Vote {
                slot: num(&v["slot"]),
                key_id: word(&v["keyId"]),
                account: account(&v["account"]),
                weight: dec(&v["w"]),
            })
            .collect();
        let auth: Vec<(B32, Option<B32>)> = end["authorizationChanges"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (word(&x["keyId"]), (!x["account"].is_null()).then(|| word(&x["account"]))))
            .collect();
        // The ops: the Incident writes before the block's first walk op are
        // written before it, the others by its transactions.
        let walking = |o: &Value| matches!(text(&o["op"]), "walkStart" | "walkUnit" | "walkFinish" | "offRosterUnit");
        let first_walk = ops.iter().position(|(_, o)| walking(o)).unwrap_or(ops.len());
        let (mut before, mut edits, mut enrolls) = (Vec::new(), Vec::new(), Vec::new());
        for (n, (i, o)) in ops.iter().enumerate() {
            match text(&o["op"]) {
                "setIncident" => {
                    let w = (
                        word(&o["account"]),
                        num(&o["fromDay"]) as u32,
                        num(&o["toDay"]) as u32,
                        num(&o["step"]) as u8,
                    );
                    if n < first_walk {
                        before.push(w)
                    } else {
                        edits.push(w)
                    }
                }
                "enroll" => enrolls.push((*i, *o)),
                "walkStart" | "walkUnit" | "walkFinish" | "offRosterUnit" | "endBlock" => {}
                k => return Err(format!("{}: a {k} op: neither case has one", at(*i))),
            }
        }
        let inputs = Inputs { slot, proposer: (account(&p["account"]), word(&p["keyId"])), votes, auth, before, edits };
        let base = self.s.copy_full();
        let mut r = self.system(&base, &inputs, budget, None)?;
        // Each Incident write before the block gives the file's record.
        for (a, f, t, st) in &inputs.before {
            let got = settle::incident(&r.o, a).map_err(ex)?;
            ensure((got.from_day, got.to_day, got.step) == (*f, *t, *st), || {
                format!(
                    "{}: {}'s Incident is ({}, {}, {}), the file's ({f}, {t}, {st})",
                    at(ei),
                    hex(a),
                    got.from_day,
                    got.to_day,
                    got.step
                )
            })?;
        }
        // The start, against the file's.
        let starts: Vec<&(usize, &Value)> = ops.iter().filter(|(_, o)| o["op"] == "walkStart").collect();
        let untaken0 = self.untaken;
        let mut start_returns = 0;
        match (&r.run.start, starts.as_slice()) {
            (None, []) => {}
            (Some(st), [(i, o)]) => {
                ensure(self.untaken == 0, || format!("{}: a walk starts with the last one's shares untaken", at(*i)))?;
                let days = o["days"].as_array().unwrap();
                ensure(
                    st.day == num(&o["firstDay"]) as u32
                        && u64::from(st.last_day - st.day) + 1 == days.len() as u64
                        && num(&o["proposerShareBps"]) == u64::from(rules.proposer_share_bps),
                    || format!("{}: chain-exec starts days {} to {}", at(*i), st.day, st.last_day),
                )?;
                for ((ds, read), x) in st.days.iter().zip(&st.read).zip(days) {
                    let mut keys: Vec<Value> = read
                        .keys
                        .iter()
                        .map(|k| {
                            json!({"keyId": hex(&k.key_id), "bucket": hex(&awards::holder(&k.account, &k.key_id)),
                                   "proposerWeight": k.blocks.to_string(), "voterWeight": k.votes.to_string()})
                        })
                        .collect();
                    keys.sort_by(|a, b| text(&a["keyId"]).cmp(text(&b["keyId"])));
                    let got = json!({"day": ds.day, "issuance": ds.issuance.to_string(),
                                     "proposerTotal": read.slots.to_string(), "voterTotal": read.vote_total.to_string(),
                                     "keys": keys});
                    ensure(got == *x, || {
                        format!("{}: chain-exec's start of day {}: {got}, the file's {x}", at(*i), ds.day)
                    })?;
                }
                start_returns = st.days.iter().map(|d| d.paid_return).sum::<u128>();
                self.untaken = start_returns;
                self.walk_first = st.day;
                self.tally.starts += 1;
                // Its ForfeitEntries, which no unit changes, with the
                // returns it fixed, are within the FORFEIT_POOL it read.
                let left = entries_left(&pool_list(&r.o)).unwrap();
                ensure(left + start_returns <= st.forfeit_pool, || {
                    format!(
                        "{}: ForfeitEntries' left {left} and {start_returns} owed above FORFEIT_POOL {}",
                        at(*i),
                        st.forfeit_pool
                    )
                })?;
            }
            (got, want) => {
                return Err(format!(
                    "{}: chain-exec's start {:?}, the file's {} starts",
                    at(ei),
                    got.as_ref().map(|s| s.day),
                    want.len()
                ))
            }
        }
        // The walk's units, then its finish.
        let mut units = Vec::new();
        let walk_ops: Vec<&(usize, &Value)> = ops.iter().filter(|(_, o)| o["op"] == "walkUnit").collect();
        let ran = r.run.chunks.ran.clone();
        ensure(walk_ops.len() == ran.len(), || {
            format!("{}: chain-exec runs {} units, the file {}", at(ei), ran.len(), walk_ops.len())
        })?;
        let mut returned = Vec::new();
        for ((i, o), u) in walk_ops.iter().zip(&ran) {
            ensure((word(&o["account"]), word(&o["validatorKeyId"])) == (u.account, u.key_id), || {
                format!(
                    "{}: chain-exec walks ({}, {}), the file's unit another",
                    at(*i),
                    hex(&u.account),
                    hex(&u.key_id)
                )
            })?;
            // The file's naming of the key is the map chain-exec read.
            let namer = if u.key_id == ZERO { None } else { self.names.get(&u.key_id).copied() };
            let named = u.key_id == ZERO || namer == Some(u.account);
            let holder = namer.map_or(ZERO, |n| awards::holder(&n, &u.key_id));
            ensure(
                o["named"].as_bool() == Some(named)
                    && o["namer"] == namer.map_or(Value::Null, |n| json!(hex(&n)))
                    && word(&o["holder"]) == holder,
                || format!("{}: the file's naming is not the map's", at(*i)),
            )?;
            let back = match u.units.as_slice() {
                [Unit::Settled { parts, .. }] => parts.proposer_returned + parts.voter_returned,
                _ => 0,
            };
            returned.push(back);
            self.untaken =
                self.untaken.checked_sub(back).ok_or_else(|| format!("{}: a return no start fixed", at(*i)))?;
            units.push(self.walk_unit(*i, u)?);
        }
        let finished = ops.iter().position(|(_, o)| o["op"] == "walkFinish");
        ensure(r.run.chunks.done.is_some() == finished.is_some(), || {
            format!("{}: chain-exec finishes the walk: {:?}, the file: {finished:?}", at(ei), r.run.chunks.done)
        })?;
        if let Some(f) = finished {
            // Right after the walk's last op in the block, every share of
            // its returns taken.
            ensure(f > 0 && matches!(text(&ops[f - 1].1["op"]), "walkUnit" | "walkStart"), || {
                format!("{}: the finish is not right after the walk's last unit", at(ops[f].0))
            })?;
            ensure(self.untaken == 0, || format!("{}: {} of the walk's returns untaken", at(ops[f].0), self.untaken))?;
        }
        // The best-effort walk's units.
        let off_ops: Vec<&(usize, &Value)> = ops.iter().filter(|(_, o)| o["op"] == "offRosterUnit").collect();
        let off = r.walk.units.clone();
        ensure(off_ops.len() == off.len(), || {
            format!("{}: the best-effort walk runs {} units, the file {}", at(ei), off.len(), off_ops.len())
        })?;
        for ((i, o), u) in off_ops.iter().zip(&off) {
            ensure(word(&o["account"]) == u.account, || {
                format!("{}: the best-effort walk is at {}", at(*i), hex(&u.account))
            })?;
            units.push(match (&u.kind, &u.detail) {
                (OffUnit::Settle { .. }, Some((s @ Unit::Settled { .. }, _))) => {
                    self.tally.off_settles += 1;
                    self.tally.off_closed += usize::from(u.closed);
                    settled_json(*i, s, u.closed)
                }
                (k, _) => return Err(format!("{}: the best-effort walk's {k:?}: neither case has one", at(*i))),
            });
        }
        // The block's transactions, then its end.
        for (a, f, t, st) in &inputs.edits {
            awards::write_incident(&mut r.o, a, *f, *t, *st).map_err(ex)?;
        }
        let key_days = |v: &dyn StateScan| -> BTreeSet<Vec<u8>> {
            family_rows(v, family::KEY_DAY).into_iter().map(|(k, _)| k).collect()
        };
        let had = key_days(&r.o);
        {
            let epoch = |x: u64| self.sched.epoch(x).unwrap();
            let window = VoteWindow { inclusion_epochs: u64::from(rules.vote_inclusion_epochs), epoch: &epoch };
            let day_of = |x: u64| self.day_of(x);
            let clock = Clock { window, day_of: &day_of, issuance_start_day: rules.issuance_start_day };
            let e = End { slot, proposer: inputs.proposer, weight: self.w, votes: &inputs.votes };
            if let Err(x) = awards::block_end(&mut r.o, &clock, &e, &self.cur).map_err(ex)? {
                return Err(format!("{}: block_end makes the block invalid: {x:?}", at(ei)));
            }
        }
        // Each key's first weight of a day is the file's `enroll`: its
        // KeyDay names the op's account, whose bucket of the key, its
        // holder the op's, it enrolled.
        let new: BTreeSet<Vec<u8>> = key_days(&r.o).difference(&had).cloned().collect();
        let mut want = BTreeSet::new();
        for (i, o) in &enrolls {
            let (a, k, d) = (word(&o["account"]), word(&o["validatorKeyId"]), num(&o["day"]) as u32);
            let kd = typed::get::<KeyDay, _>(&r.o, &keys::key_day(d, &k)).unwrap();
            ensure(kd.account == a && word(&o["holder"]) == awards::holder(&a, &k), || {
                format!("{}: KeyDay ({d}, {}) names {}, the file's {}", at(*i), hex(&k), hex(&kd.account), hex(&a))
            })?;
            ensure(chain_state::records::exists(&r.o, &keys::bucket(&a, &k)).unwrap(), || {
                format!("{}: no Bucket of the enrolled key", at(*i))
            })?;
            want.insert(keys::key_day(d, &k)[2..].to_vec());
        }
        ensure(new == want, || {
            format!("{}: block_end writes {} KeyDays, the file enrolls {}", at(ei), new.len(), want.len())
        })?;
        self.tally.enrolls += enrolls.len();
        let start = r.run.start.clone();
        let diff = r.o.into_diff();
        // The state after every unit: each prefix of the block's units
        // again, from the state before the block, under a budget (for the
        // best-effort walk a room) that is the prefix's own work, so the
        // run stops after exactly those units.
        let mut owed = untaken0.max(start_returns);
        let mut b_k = 0;
        for (k, u) in ran.iter().enumerate() {
            b_k += u.work;
            let pr = self.system(&base, &inputs, b_k, Some(0))?;
            self.tally.prefix_runs += 1;
            ensure(pr.run.chunks.ran[..] == ran[..=k] && pr.run.start == start, || {
                format!("{}: the prefix run of {} units ran others", at(walk_ops[k].0), k + 1)
            })?;
            owed -= returned[k];
            let bad = self.checks(&pr.o, owed, &at(walk_ops[k].0));
            faults.extend(bad);
            if let Some(x) = self.prefix_invariant(&pr.o, &lin, Some(u)) {
                faults.push(format!("{}: {x}", at(walk_ops[k].0)));
            }
        }
        let mut room = 0;
        for (k, u) in off.iter().enumerate() {
            room += u.work;
            let pr = self.system(&base, &inputs, budget, Some(room))?;
            self.tally.prefix_runs += 1;
            ensure(pr.walk.units[..] == off[..=k] && pr.run.chunks.ran == ran, || {
                format!("{}: the prefix run of {} best-effort units ran others", at(off_ops[k].0), k + 1)
            })?;
            let bad = self.checks(&pr.o, owed, &at(off_ops[k].0));
            faults.extend(bad);
            if let Some(x) = self.prefix_invariant(&pr.o, &lin, None) {
                faults.push(format!("{}: {x}", at(off_ops[k].0)));
            }
        }
        self.s.apply(&diff).unwrap();
        self.parent = slot;
        self.height += 1;
        for (k, a) in &inputs.auth {
            match a {
                Some(a) => self.names.insert(*k, *a),
                None => self.names.remove(k),
            };
        }
        self.tally.blocks += 1;
        if finished.is_some() {
            // Every KeyDay of the walk's days paid (the Lean model's
            // AwardsLeft refusal).
            let fin = awards::cursor(&self.s).unwrap().finished_day;
            let left: Vec<u32> = family_rows(&self.s, family::KEY_DAY)
                .iter()
                .map(|(k, _)| u32::from_be_bytes(k[..4].try_into().unwrap()))
                .filter(|d| *d <= fin)
                .collect();
            ensure(left.is_empty(), || format!("{}: KeyDays left at the finish: {left:?}", at(ei)))?;
        }
        // The node's after-block check: 8.1's invariant and 7.4's under
        // vestRule 2 (`settle::linear_invariant`).
        if let Err(x) = chain_exec::consensus::invariant::check_with(&self.s, &self.sched, slot) {
            faults.push(format!("{}: after the block, {x}", at(ei)));
        }
        let s = self.s.copy_full();
        let bad = self.checks(&s, self.untaken, &at(ei));
        faults.extend(bad);
        Ok((units, self.block_json(slot)))
    }

    /// 7.4's invariant on a prefix state (`settle::linear_invariant`),
    /// which chain-exec holds after every block. Inside an account's turn,
    /// `u` its last unit and not its own bucket's, a key bucket's fold can
    /// move entries into an own bucket with no Bucket record; the own
    /// unit, which closes the turn, writes it (`OwnUnit::Leave` or
    /// `Settle`). For that one bucket the check stands in the record a
    /// leaver writes, `cycle` the walk's first day less one, and then runs
    /// the invariant whole.
    fn prefix_invariant(
        &mut self,
        view: &Overlay<'_, State>,
        lin: &SettleRules,
        u: Option<&settle::Ran>,
    ) -> Option<String> {
        self.tally.invariants += 1;
        let mut o = Overlay::new(view);
        if let Some(u) = u.filter(|u| !u.account_done) {
            let own = keys::bucket(&u.account, &ZERO);
            let listed = chain_state::records::exists(&o, &keys::vest_entries(&u.account, &ZERO)).unwrap();
            if listed && !chain_state::records::exists(&o, &own).unwrap() {
                let b = typed::Bucket { cycle: self.walk_first - 1, ..typed::Bucket::default() };
                typed::put(&mut o, &own, &b).unwrap();
                self.tally.stand_ins += 1;
            }
        }
        settle::linear_invariant(&o, lin, &self.cur).err().map(|x| format!("on the state after it, {x}"))
    }

    /// The block's end as the file writes it.
    fn block_json(&mut self, slot: u64) -> Value {
        let s = &self.s;
        let balances: Vec<Value> =
            self.watch.iter().map(|(k, h)| json!(money::balance(s, *k, h, &self.cur).unwrap().to_string())).collect();
        let vest = vest_lists(s);
        let pool = pool_list(s);
        let holders: BTreeSet<&B32> = vest.keys().chain(self.prev_vest.keys()).collect();
        let changed: Vec<Value> = holders
            .into_iter()
            .filter(|h| vest.get(*h) != self.prev_vest.get(*h))
            .map(|h| json!({"holder": hex(h), "entries": entries_json(vest.get(h).map_or(&[][..], |e| &e[..]))}))
            .collect();
        let mut b = json!({"slot": slot, "balances": balances, "issued": settle::issued(s, &self.cur).unwrap().to_string(),
                           "finishedDay": awards::cursor(s).unwrap().finished_day, "vestEntries": changed});
        if pool != self.prev_pool {
            b["forfeitEntries"] = entries_json(&pool);
        }
        self.prev_vest = vest;
        self.prev_pool = pool;
        b
    }
}

/// A settled unit as the file writes it; the best-effort walk's `closed`,
/// its vestDust close, counts as its record removed.
fn settled_json(i: usize, u: &Unit, closed: bool) -> Value {
    let Unit::Settled { account, key_id, first, cycle, award, released, fees, forfeited, unvested, removed, .. } = u
    else {
        unreachable!("a settled unit")
    };
    json!({"opIndex": i, "result": "settled", "holder": hex(&awards::holder(account, key_id)), "firstDay": first,
           "lastDay": cycle,
           "record": {"award": award.to_string(), "released": released.to_string(), "fees": fees.to_string(),
                      "forfeited": forfeited.to_string(), "unvested": unvested.to_string()},
           "removed": *removed || closed})
}

/// One case: its counts, or its faults through the block with the first.
fn run(c: &Value) -> Result<Tally, String> {
    let mut cs = Case::new(c);
    let ops: Vec<(usize, &Value)> = c["ops"].as_array().unwrap().iter().enumerate().collect();
    let units = c["expect"]["units"].as_array().unwrap();
    let blocks = c["expect"]["blocks"].as_array().unwrap();
    let (mut u, mut b) = (0, 0);
    let mut faults = Vec::new();
    for blk in ops.split_inclusive(|(_, o)| o["op"] == "endBlock") {
        let (got_units, got_block) = match cs.block(blk, &mut faults) {
            Ok(x) => x,
            Err(e) => {
                faults.push(e);
                break;
            }
        };
        for g in got_units {
            match units.get(u) {
                Some(w) if *w == g => {}
                Some(w) => faults.push(format!(
                    "{} op {} (block of slot {}): the unit differs from the file:\n    replay {g}\n    file   {w}",
                    cs.id, g["opIndex"], got_block["slot"]
                )),
                None => faults.push(format!("{}: a unit the file does not have", cs.id)),
            }
            u += 1;
        }
        match blocks.get(b) {
            Some(w) if *w == got_block => {}
            Some(w) => faults.push(format!(
                "{}: the block of slot {} differs from the file:\n    replay {got_block}\n    file   {w}",
                cs.id, got_block["slot"]
            )),
            None => faults.push(format!("{}: a block the file does not have", cs.id)),
        }
        b += 1;
        if !faults.is_empty() {
            break;
        }
    }
    if faults.is_empty() && (u, b) != (units.len(), blocks.len()) {
        faults.push(format!("{}: {u} units and {b} blocks, the file {} and {}", cs.id, units.len(), blocks.len()));
    }
    if faults.is_empty() {
        return Ok(cs.tally);
    }
    const SHOWN: usize = 8;
    let more = faults.len().saturating_sub(SHOWN);
    faults.truncate(SHOWN);
    if more > 0 {
        faults.push(format!("{}: and {more} more through the block's end", cs.id));
    }
    Err(faults.join("\n"))
}

/// Both cases of `walkl_linear.json` through chain-exec, block by block.
#[test]
fn the_linear_walk_through_chain_exec() {
    let f = file();
    assert_eq!(f["format"], "6529-ledger-vectors/1");
    // The ledger format's rule version. Each case runs under the logs'
    // schedule (`schedule`), which this does not name.
    assert_eq!(f["ruleVersion"], 1);
    let cases = f["cases"].as_array().unwrap();
    let ids: Vec<&str> = cases.iter().map(|c| text(&c["id"])).collect();
    assert_eq!(ids, TALLY.map(|t| t.0));
    let mut bad = Vec::new();
    for (c, (id, want)) in cases.iter().zip(TALLY) {
        assert_eq!(c["kind"], "walkLinear");
        match run(c) {
            Ok(t) if t == want => println!("{id}: {t:?}"),
            Ok(t) => bad.push(format!("{id}: the counts {t:?}, not {want:?}")),
            Err(e) => bad.push(e),
        }
    }
    assert!(bad.is_empty(), "\n{}", bad.join("\n"));
}
