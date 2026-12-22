//! The Lean lane's settle cases through `daily`, the settle execution runs
//! (CHAIN-SPEC 7.5): the start's cuts stored in the
//! cursor, then each unit of the walk by `daily::unit_kind`, a settled
//! bucket by `bucket_day` and a fold by `fold`, `fold_into`, `key_unit`
//! and `own_fold`. Every case of the pinned copies (`replay.rs`'s `LEAN`)
//! whose ops are only settles, chunks and block ends, and whose settle the
//! file accepts, runs here and must give the file's `post`. The settles
//! the file refuses are the format's checks, which `replay.rs` runs over
//! `settle::SettleRun`; section 7 keeps its lists itself and has no such
//! refusal.
//!
//! The test ledger (`common::Ledger`) runs everything around the units:
//! block ends, the payouts by award mode and route, the proofs of the
//! reward addresses, and the balance moves each unit's figures give.
//!
//! **What is bypassed, and why.** `daily::start` takes the day's issuance
//! `D` from 7.1's schedule (`daily::issuance`, the award schedule from
//! `issuanceStartDay`). The ledger format names `D` in each settle op, and
//! the Lean cases settle small cycles with small amounts that no day of
//! the schedule gives. So the start here is `daily::start_with`, which
//! `start` calls with the schedule's `D`, given the case's `D`: the cut at
//! the supply cap, `Q = release(P)`, the halves and the four cuts over the
//! keys whose account has no incident are execution's own code. Only the
//! schedule's read is left out. A case's cycle n settles as day
//! `issuanceStartDay + n`, its `lastDay`s moved the same way, and its
//! records are written back under n.
//!
//! **Which fold decisions daily makes here.** The format names each fold's
//! destination (`foldTo`) and holds no authorization records, so whether
//! an account still names a key is in the case only through a key's
//! weight for the day (its bucket dated to the day, `lastDay`). So:
//! - an own bucket: whether its payout reaches another account comes from
//!   the case's bindings and merges (`Ledger::receiver`), and daily's
//!   `unit_kind` decides OwnFold or a settle, checked against `foldTo`;
//! - a key bucket dated to the day: daily settles it, checked against the
//!   format (no fold);
//! - a key bucket below the day: whether its key is still named is taken
//!   from `foldTo` (none: named), counted apart;
//! - every fold's destination is daily's, with `foldTo` only its check:
//!   the receiving account's own bucket for an own fold, its plan from
//!   whether the walk has passed that bucket (`own_fold`; no accepted case
//!   has a receiving bucket the walk ran before the fold, so here both of
//!   its arms give the one plan); and for a key fold `fold_into`, with the
//!   account its payouts reach from the case and the key's namer from the
//!   walk. A key bucket lives while its account names the key, whether or
//!   not the key earns (7.5, the draft rules; at
//!   draft B, lines 6705-6706). So a key's namers are the accounts whose
//!   bucket of it does not fold this day: one dated to the day, its
//!   `lastDay` the day or later, or one below the day with no `foldTo`,
//!   which the case keeps named (`settle/named-no-weight`). A KeyDay is no
//!   mark of naming, since a named key may earn nothing on the day. A key
//!   the day moved has two namers, its weight in the old bucket and its new
//!   one enrolled (`settle/key-two-buckets`). A folding bucket is not among
//!   its key's namers, so its namer is the one other account among them.
//!
//! The replay runs daily's destination and lists every unit where it and
//! the case differ (`KNOWN`, each case's one such unit). There the replay
//! records the difference, then follows the case's `foldTo`, so the rest
//! of the case is checked against the file.
//!
//! **What does not run here.** Eighteen accepted settle cases of
//! conservation.json also hold transactions or the binding step's system
//! work (`OTHER_OPS`): tx, BIND, MERGE, UNBIND, clock or PENDING_EXPIRE,
//! which chain-econ's ledger cannot apply. chain-exec's
//! `lean_conservation.rs` passes over every case with a settle (section
//! 7), so in this repository they run nowhere; the Lean lane's own
//! runners run them (`scripts/ledger_conservation.py` and
//! `LedgerRunConservation.lean`).
//!
//! The reference accepts cases with 36 key folds,
//! each into its own account's own bucket, and 2 own folds; none folds a
//! key into a linked account's bucket, so `fold_into`'s Linked answer is
//! not reached here. The section 7 logs' replay checks it against its
//! model (`spec_settle_logs.rs` through `section7::shadow`, vectors
//! `foldWalk`, `bindingLog` and `mergeLog`).

mod common;

use std::collections::BTreeMap;

use chain_econ::daily::{
    self, bucket_day, fold_into, key_unit, own_fold, start_with, unit_kind, BucketIn, DayKey, DestPrep, FoldInto,
    FoldPlan, KeyFold, KeyUnit, SettleCursor, SettlePrices, SettleRules, SettleValues, StartIn, UnitKind, B32,
};
use chain_econ::vesting::DayRecord;
use common::*;
use serde_json::{json, Value};

/// The cases whose fold daily sends elsewhere than the file's `foldTo`,
/// each required to still differ.
/// - `settle/fold-to-other-account`: the file folds account 1's bucket of
///   key 21 into account 2's bucket of it, with no binding or merge
///   linking the two: draft B's fold to the namer, changed; the
///   conservation row's settle walk is allow-listed. 7.5 at
///   draft A (lines 47426-47435 and 47444-47446) keeps what the key earned
///   under account 1 in account 1's own bucket, as daily's `fold_into`
///   does. The settle refuses the fold on its side (`replay.rs`'s
///   `LEAN_DIFFERS`, `settle::check_folds`).
const KNOWN: [(&str, &str, &str); 1] = [(
    "conservation.json",
    "settle/fold-to-other-account",
    "0xbb00000000000000000000000000000000000000000000000000000000000001",
)];

/// The key folds whose key another account names on the day, in the
/// accepted cases: the file, the case, the folding unit and the namer. Here
/// fold-to-other-account's, account 2, into whose bucket of key 21 the
/// case folds, and which daily, with no link, passes over.
const NAMERS: [(&str, &str, &str, &str); 1] = [(
    "conservation.json",
    "settle/fold-to-other-account",
    "0xbb00000000000000000000000000000000000000000000000000000000000001",
    "0x000000000000000000000000000000000000000000000000000000000000ac02",
)];

/// The accepted settle cases with ops chain-econ's ledger cannot apply
/// (above).
const OTHER_OPS: [&str; 18] = [
    "settle/reward-to-unproven-address",
    "settle/chunks/tips-before-and-after",
    "settle/chunks/tip-inside-account",
    "merged/merge-between-chunks",
    "award/set-auto-then-settle",
    "award/merged-own-bucket-keeps-claimable",
    "run/mixed/0",
    "run/mixed/1",
    "run/mixed/2",
    "run/mixed/3",
    "run/mixed/4",
    "run/mixed/5",
    "run/mixed/6",
    "run/mixed/7",
    "run/mixed/8",
    "run/mixed/9",
    "run/mixed/10",
    "run/mixed/11",
];

fn word(h: &str) -> B32 {
    assert!(h.len() == 66 && h.starts_with("0x"), "not a word: {h}");
    let mut w = [0u8; 32];
    for (i, b) in w.iter_mut().enumerate() {
        *b = u8::from_str_radix(&h[2 + 2 * i..4 + 2 * i], 16).unwrap();
    }
    w
}

fn hex(v: &Value) -> String {
    let h = v.as_str().unwrap_or_else(|| panic!("not hex: {v}"));
    word(h);
    h.to_string()
}

const ZERO: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// One unit of the walk as the case's settle names it, its `lastDay` moved
/// to the settle's day numbering.
#[derive(Clone, Debug)]
struct Unit {
    id: String,
    account: String,
    key: Option<String>,
    last_day: u32,
    fold_to: Option<String>,
    reward_to: (u8, String),
    step: u8,
    key_day: Option<(u128, u128)>,
}

/// A settle under way: its cycle and day, the cursor its start stored,
/// the units left, and each bucket of the walk by (account, key).
#[derive(Clone, Debug)]
struct Run {
    cycle: u32,
    day: u32,
    cursor: SettleCursor,
    rules: SettleRules,
    left: Vec<Unit>,
    bucket_of: BTreeMap<(String, String), String>,
    /// Each key, and the accounts whose bucket of it does not fold this
    /// day: the account that names the key, and on the day the key moved,
    /// the one it moved from.
    named_by: BTreeMap<String, Vec<String>>,
    /// The units the walk has run.
    done: std::collections::BTreeSet<String>,
}

/// How many fold decisions daily made against the case, how many it took
/// from the case's `foldTo`, and the units by kind.
#[derive(Clone, Debug, Default)]
struct Tally {
    kinds_checked: usize,
    kinds_from_fold_to: usize,
    destinations: usize,
    settled: usize,
    key_folds: usize,
    linked_folds: usize,
    own_folds: usize,
}

/// The replay's state: the test ledger, the settle under way, the tally,
/// where daily and the case differ, by unit, and the unit whose fold
/// follows the case's `foldTo` (`KNOWN`).
struct Replay {
    l: Ledger,
    run: Option<Run>,
    tally: Tally,
    differs: Vec<(String, String)>,
    follow: Option<String>,
    /// Each key fold with a namer: its unit and the namer.
    namers: Vec<(String, String)>,
}

impl Replay {
    /// REWARD_AND_FEE_SETTLE, which the file accepts: its start, then its
    /// first chunk or every unit.
    fn settle(&mut self, body: &Value) {
        assert!(self.run.is_none(), "a settle under way");
        let cycle = u32::try_from(body["cycle"].as_u64().unwrap()).unwrap();
        let bps = u16::try_from(body["proposerShareBps"].as_u64().unwrap()).unwrap();
        let rules = SettleRules::new(SettleValues { proposer_share_bps: bps, ..SettleValues::V1 }, SettlePrices::V1)
            .expect("the case's share");
        let day = rules.issuance_start_day + cycle;
        // The keys, each with its weights in its own bucket.
        let mut weights: BTreeMap<String, (String, u128, u128)> = BTreeMap::new();
        for k in body["keys"].as_array().unwrap() {
            let w = (hex(&k["keyId"]), dec(&k["proposerWeight"]), dec(&k["voterWeight"]));
            assert!(weights.insert(hex(&k["bucket"]), w).is_none(), "two keys in one bucket");
        }
        let mut units = Vec::new();
        let (mut reward_to, mut order) = (BTreeMap::new(), Vec::new());
        for b in body["buckets"].as_array().unwrap() {
            let id = hex(&b["holder"]);
            let account = b.get("account").map_or_else(|| id.clone(), hex);
            let key = b.get("validatorKeyId").map(hex).filter(|k| k != ZERO);
            let last_day = b.get("lastDay").map_or(0, |d| u32::try_from(d.as_u64().unwrap()).unwrap());
            let to =
                (u8::try_from(b["rewardTo"]["holderKind"].as_u64().unwrap()).unwrap(), hex(&b["rewardTo"]["holder"]));
            let key_day = weights.get(&id).map(|(k, p, v)| {
                assert_eq!(Some(k), key.as_ref(), "a key's weight in another key's bucket");
                (*p, *v)
            });
            reward_to.insert(id.clone(), to.clone());
            order.push(id.clone());
            units.push(Unit {
                id,
                account,
                key,
                last_day: rules.issuance_start_day + last_day,
                fold_to: b.get("foldTo").map(hex).filter(|t| t != ZERO),
                reward_to: to,
                step: u8::try_from(b["incident"].as_u64().unwrap()).unwrap(),
                key_day,
            });
        }
        // 1-2. The start, with the case's D (above): the day's keys, each
        // with its weights and its account's incident step, KeyDayAt's
        // order by keyId.
        let mut keys: Vec<DayKey> = units
            .iter()
            .filter_map(|u| {
                let (blocks, votes) = u.key_day?;
                Some(DayKey { key_id: word(u.key.as_ref().unwrap()), blocks, votes, incident: u.step })
            })
            .collect();
        keys.sort_by_key(|k| k.key_id);
        let x = StartIn {
            day,
            issued: self.l.issued,
            forfeit_pool: self.l.get(SYSTEM, FORFEIT_POOL),
            slots: dec(&body["proposerTotal"]),
            vote_total: dec(&body["voterTotal"]),
            keys: &keys,
        };
        let start = start_with(&rules, dec(&body["issuance"]), &x).unwrap();
        let accounts: std::collections::BTreeSet<&String> = units.iter().map(|u| &u.account).collect();
        let mut cursor = SettleCursor {
            finished_day: day - 1,
            accounts: u32::try_from(accounts.len()).unwrap(),
            ..SettleCursor::default()
        };
        cursor.begin_day(day, &start, &rules).unwrap();
        let bucket_of =
            units.iter().filter_map(|u| u.key.clone().map(|k| ((u.account.clone(), k), u.id.clone()))).collect();
        // Who names each key: the accounts whose bucket of it does not fold
        // this day, dated to the day or below it with no foldTo; two on
        // the day the key moved.
        let mut named_by: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let folds = |u: &Unit| u.last_day < day && u.fold_to.as_ref().is_some_and(|t| *t != u.id);
        for u in units.iter().filter(|u| u.key.is_some() && !folds(u)) {
            named_by.entry(u.key.clone().unwrap()).or_default().push(u.account.clone());
        }
        self.l.prove(&reward_to, &order);
        self.l.next_cycle = cycle + 1;
        let done = std::collections::BTreeSet::new();
        self.run = Some(Run { cycle, day, cursor, rules, left: units, bucket_of, named_by, done });
        let k = body.get("chunk").map_or(usize::MAX, |k| usize::try_from(k.as_u64().unwrap()).unwrap());
        self.chunk(k);
    }

    /// The next `k` units of the settle under way, each on the balances
    /// it finds.
    fn chunk(&mut self, k: usize) {
        let mut run = self.run.take().expect("a settle under way");
        let n = k.min(run.left.len());
        let units: Vec<Unit> = run.left.drain(..n).collect();
        for u in units {
            self.unit(&run, &u);
            run.done.insert(u.id);
        }
        self.run = (!run.left.is_empty()).then_some(run);
    }

    /// One unit: daily's kind, then its fold or its day.
    fn unit(&mut self, run: &Run, u: &Unit) {
        let (day, cycle) = (run.day, run.cycle);
        let c = SettleCursor { step: u.step, ..run.cursor };
        let key = u.key.as_deref().map_or([0; 32], word);
        let receiver = self.l.receiver(&u.account);
        let kind = match &u.key {
            None => {
                self.tally.kinds_checked += 1;
                unit_kind(&key, false, 0, day, receiver != u.account)
            }
            Some(_) if u.last_day >= day => {
                // Dated to the day: named whatever the case says.
                self.tally.kinds_checked += 1;
                unit_kind(&key, false, u.last_day, day, false)
            }
            Some(_) => {
                self.tally.kinds_from_fold_to += 1;
                unit_kind(&key, u.fold_to.is_none(), u.last_day, day, false)
            }
        };
        let (un, fe, p) =
            (self.l.get(UNVESTED, &u.id), self.l.get(FEE_ACCRUAL, &u.id), self.l.get(SYSTEM, FORFEIT_POOL));
        let dest = match kind {
            UnitKind::Settle => None,
            UnitKind::OwnFold => {
                // Into the receiving account's own bucket. Its next settle
                // is this day's, or the next day's once the walk has run
                // it; either way the move alone, nothing settled around it.
                let ran = run.done.contains(&receiver);
                let (next_day, dest_cycle) = if ran { (day + 1, day) } else { (day, day - 1) };
                assert_eq!(
                    own_fold(next_day, day, Some(dest_cycle)),
                    Ok(FoldPlan { dest: DestPrep::None, passed: None })
                );
                self.tally.own_folds += 1;
                Some(receiver.clone())
            }
            UnitKind::KeyFold => {
                let k = u.key.clone().unwrap();
                // The key's namer, from the walk: the one other account
                // whose bucket of the key does not fold this day. The
                // folding bucket is not among them.
                let others: Vec<&String> =
                    run.named_by.get(&k).into_iter().flatten().filter(|a| **a != u.account).collect();
                assert!(others.len() <= 1, "{}: a key named by two other accounts: {others:?}", u.id);
                let namer = others.first().map(|a| word(a));
                // The namer fold_into is given, as the word it reads.
                if let Some(n) = namer {
                    let hex: String = n.iter().map(|b| format!("{b:02x}")).collect();
                    self.namers.push((u.id.clone(), format!("0x{hex}")));
                }
                let into = fold_into(&word(&u.account), namer.as_ref(), &word(&receiver)).unwrap();
                assert_eq!(
                    key_unit(day, u.last_day, day, Some(into)),
                    Ok(KeyUnit { settle: None, fold: Some(KeyFold { day, into }) })
                );
                self.tally.key_folds += 1;
                Some(match into {
                    FoldInto::Own => u.account.clone(),
                    FoldInto::Linked(n) => {
                        self.tally.linked_folds += 1;
                        // The key's bucket under the linked account, in
                        // the walk.
                        let n = run.bucket_of.keys().map(|x| &x.0).find(|a| word(a) == n);
                        run.bucket_of[&(n.expect("the linked account's bucket of the key in the walk").clone(), k)]
                            .clone()
                    }
                })
            }
        };
        // The fold's destination and kind against the case's foldTo.
        let folds_in_case = u.fold_to.is_some() && (u.key.is_none() || u.last_day < day);
        if dest.is_some() || folds_in_case {
            self.tally.destinations += usize::from(dest.is_some());
            if dest != u.fold_to.clone().filter(|_| folds_in_case) {
                let why = format!("{}: daily folds it to {dest:?}, the case to {:?}", u.id, u.fold_to);
                self.differs.push((u.id.clone(), why));
            }
        }
        // A KNOWN unit, its difference recorded, follows the case's fold.
        let dest = match self.follow.as_ref() {
            Some(f) if *f == u.id => u.fold_to.clone().filter(|_| folds_in_case),
            _ => dest,
        };
        match dest {
            Some(to) => {
                let f = daily::fold(un, fe, c.step, p).unwrap();
                self.l.set(SYSTEM, FORFEIT_POOL, f.forfeit_pool);
                self.l.set(UNVESTED, &u.id, 0);
                self.l.set(FEE_ACCRUAL, &u.id, 0);
                self.l.credit(UNVESTED, &to, f.unvested);
                self.l.credit(FEE_ACCRUAL, &to, f.fees);
            }
            None => {
                if u.key.is_some() {
                    assert_eq!(
                        key_unit(day, u.last_day, day, None).map(|x| (x.settle, x.fold)),
                        Ok((Some((day, day)), None))
                    );
                }
                let x = BucketIn { unvested: un, fees: fe, key_day: u.key_day };
                let b = bucket_day(&c, &key, &x, p, &run.rules.vesting).unwrap();
                self.l.set(SYSTEM, FORFEIT_POOL, b.forfeit_pool);
                self.l.issued += b.issued;
                self.l.set(UNVESTED, &u.id, b.unvested);
                self.l.set(FEE_ACCRUAL, &u.id, 0);
                self.l.pay(&u.account, u.key.is_none(), b.payout(), &u.reward_to);
                let r = DayRecord {
                    cycle,
                    award: b.award,
                    released: b.released,
                    fees: b.fees,
                    forfeited: b.forfeited,
                    unvested: b.unvested,
                };
                self.l.daily.insert((cycle, u.id.clone()), r);
                self.tally.settled += 1;
            }
        }
    }

    fn apply(&mut self, op: &Value) {
        match (op["op"].as_str(), op["body"]["type"].as_str()) {
            (Some("blockEnd"), _) => self.l.apply(op).expect("a block end the file accepts"),
            (_, Some("REWARD_AND_FEE_SETTLE")) => self.settle(&op["body"]),
            (_, Some("SETTLE_CHUNK")) => self.chunk(usize::try_from(op["body"]["buckets"].as_u64().unwrap()).unwrap()),
            o => panic!("not an op of the slice: {o:?}"),
        }
    }

    /// The records, the settle under way as the format writes it.
    fn json(&self) -> Value {
        let mut v = self.l.to_json();
        if self.l.names_settling {
            v["SettleUnderWay"] = match &self.run {
                None => json!([]),
                Some(r) => json!([{ "cycle": r.cycle, "buckets": r.left.iter().map(|u| &u.id).collect::<Vec<_>>() }]),
            };
        }
        v
    }
}

/// Every accepted settle case of the Lean lane's files, through daily.
#[test]
fn the_lean_settle_cases_through_daily() {
    let mut tally = Tally::default();
    let (mut cases, mut refused) = (BTreeMap::new(), 0);
    let mut other: Vec<String> = Vec::new();
    let mut namers: Vec<(String, String, String, String)> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for name in ["conservation.json", "vesting.json"] {
        let text = std::fs::read_to_string(format!("{}/vectors/lean/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let v: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(v["format"], FORMAT);
        for c in v["cases"].as_array().unwrap() {
            let ops = c["ops"].as_array().unwrap();
            if !ops.iter().any(|o| o["body"]["type"] == "REWARD_AND_FEE_SETTLE") {
                continue;
            }
            if !econ_ops_only(c) {
                if !c["expect"]["refused"].is_string() {
                    other.push(c["id"].as_str().unwrap().to_string());
                }
                continue;
            }
            if c["expect"]["refused"].is_string() {
                refused += 1;
                continue;
            }
            let id = c["id"].as_str().unwrap();
            let follow = KNOWN.iter().find(|k| (k.0, k.1) == (name, id)).map(|k| k.2.to_string());
            let mut r = Replay {
                l: Ledger::from_json(&c["pre"]),
                run: None,
                tally: Tally::default(),
                differs: vec![],
                follow: follow.clone(),
                namers: vec![],
            };
            for op in ops {
                r.apply(op);
                assert!(r.l.conserved(), "{name} {id}");
            }
            let post_differs = in_any_order(&r.json()) != in_any_order(&c["post"]);
            match &follow {
                None if r.differs.is_empty() && !post_differs => {}
                None => bad.push(format!("{name} {id}: {:?}, post differs: {post_differs}", r.differs)),
                // Exactly one unit differs, the listed one; the case
                // followed there gives the file's post.
                Some(unit) => {
                    if r.differs.iter().map(|d| &d.0).collect::<Vec<_>>() != [unit] {
                        bad.push(format!("{name} {id}: KNOWN's one unit {unit} is not what differs: {:?}", r.differs));
                    }
                    if post_differs {
                        bad.push(format!("{name} {id}: post differs, the case's fold followed"));
                    }
                }
            }
            *cases.entry(name).or_insert(0) += 1;
            namers.extend(r.namers.iter().map(|(u, a)| (name.to_string(), id.to_string(), u.clone(), a.clone())));
            for (a, b) in [
                (&mut tally.kinds_checked, r.tally.kinds_checked),
                (&mut tally.kinds_from_fold_to, r.tally.kinds_from_fold_to),
                (&mut tally.destinations, r.tally.destinations),
                (&mut tally.settled, r.tally.settled),
                (&mut tally.key_folds, r.tally.key_folds),
                (&mut tally.linked_folds, r.tally.linked_folds),
                (&mut tally.own_folds, r.tally.own_folds),
            ] {
                *a += b;
            }
        }
    }
    println!("{cases:?} accepted settle cases through daily, {refused} refused ones left to replay.rs; {tally:?}");
    assert!(bad.is_empty(), "{} cases:\n{}", bad.len(), bad.join("\n"));
    // The pinned copies' counts: a new file moves them.
    assert_eq!(other, OTHER_OPS.map(String::from).to_vec(), "the accepted settle cases with other ops");
    assert_eq!((cases["conservation.json"], cases["vesting.json"], refused), (73, 28, 43));
    let t = &tally;
    assert_eq!(
        (t.kinds_checked, t.kinds_from_fold_to, t.destinations, t.settled, t.key_folds, t.linked_folds, t.own_folds),
        (3_258, 37, 38, 3_257, 36, 0, 2),
        "the units and fold decisions"
    );
    // The key folds whose key another account names, each with its namer.
    let want: Vec<(String, String, String, String)> =
        NAMERS.iter().map(|n| (n.0.to_string(), n.1.to_string(), n.2.to_string(), n.3.to_string())).collect();
    assert_eq!(namers, want, "the key folds with a namer, and the namer");
}
